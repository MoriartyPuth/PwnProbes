package solve

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MoriartyPuth/PwnProbes/internal/execution"
	"github.com/MoriartyPuth/PwnProbes/internal/extract"
)

// oobScript is a stateful fake of an index-driven function-pointer-table target:
// a `set` action writes a numeric value into table[index] (no bounds check) and a
// `call` action invokes table[index]. It discloses the flag only when the value
// written equals the win address AND the later call targets that same index — so
// a pass proves the composed write->call actually redirected a call to win, not a
// lucky echo.
type oobScript struct {
	menu     string
	win      uint64
	flag     string
	mode     string // "", "set_index", "set_value", "call_index"
	setIndex int
	setVal   uint64
	setOK    bool
	next     string
}

func (o *oobScript) Send(b []byte) error {
	t := strings.TrimSpace(string(b))
	switch o.mode {
	case "", "menu":
		switch t {
		case "1": // set
			o.mode, o.next = "set_index", "index: "
		case "2": // call
			o.mode, o.next = "call_index", "index: "
		default:
			o.next = o.menu
		}
	case "set_index":
		o.setIndex, _ = strconv.Atoi(t)
		o.mode, o.next = "set_value", "value: "
	case "set_value":
		if v, err := strconv.ParseUint(t, 0, 64); err == nil { // accepts decimal or 0x hex
			o.setVal, o.setOK = v, true
		}
		o.mode, o.next = "menu", o.menu
	case "call_index":
		ci, _ := strconv.Atoi(t)
		o.mode = "menu"
		if o.setOK && o.setVal == o.win && ci == o.setIndex {
			o.next = o.flag // call lands on the overwritten entry -> win -> flag
		} else {
			o.next = o.menu
		}
	default:
		o.next = ""
	}
	return nil
}
func (o *oobScript) SendLine(b []byte) error { return o.Send(b) }
func (o *oobScript) RecvUntil([]byte, time.Duration) ([]byte, error) {
	r := o.next
	o.next = ""
	return []byte(r), nil
}
func (o *oobScript) RecvUntilIdle(time.Duration) []byte { r := o.next; o.next = ""; return []byte(r) }
func (o *oobScript) Received() string                   { return "" }
func (o *oobScript) Close() error                       { return nil }

type oobExecutor struct{ s execution.Session }

func (e *oobExecutor) Run(context.Context, execution.Request) (execution.Result, error) {
	return execution.Result{}, nil
}
func (e *oobExecutor) Open(context.Context, execution.SessionRequest) (execution.Session, error) {
	return e.s, nil
}

// The strategy maps a set-by-index and a call-by-index action from a numbered
// banner; it needs both, and they must differ.
func TestInferOOBMenu(t *testing.T) {
	m, ok := inferOOBMenu("1. set handler\n2. call handler\n3. quit\n")
	if !ok || m.set != 1 || m.call != 2 {
		t.Fatalf("infer = %+v ok=%v, want set=1 call=2", m, ok)
	}
	if _, ok := inferOOBMenu("1. create\n2. delete\n"); ok {
		t.Error("a menu with no call action should not infer")
	}
}

func TestClassifyOOBPrompt(t *testing.T) {
	cases := map[string]oobRole{
		"index: ":          oobIndex,
		"slot number> ":    oobIndex,
		"enter value: ":    oobValue,
		"address (hex): ":  oobValue,
		"1. set\n2. call ": oobUnknown, // menu reappeared
		"hello":            oobUnknown,
	}
	for in, want := range cases {
		if got := classifyOOBPrompt(in); got != want {
			t.Errorf("classifyOOBPrompt(%q) = %v, want %v", in, got, want)
		}
	}
}

// End to end: the composed write->call recovers a flag that neither action alone
// could — the WRITE sets table[index]=win, the CONTROL step calls that index, and
// the fake discloses the flag only for that exact pairing.
func TestOOBWriteThenCallSolves(t *testing.T) {
	ex, _ := extract.New("")
	win := uint64(0x401256)
	menu := "1. set\n2. call\n"
	sess := &oobScript{menu: menu, win: win, flag: "flag{oob_index_control}\n", next: menu}

	tc := &TargetContext{Target: Target{Bits: 64}}
	rep := &Report{Attempts: []Attempt{}, Flags: []string{}}
	s := &solver{ex: ex, path: "/tmp/vuln", remote: "r:1", report: rep, exec: &oobExecutor{s: sess}, tc: tc}

	done, err := s.oobWriteThenCall(context.Background(), oobMenu{set: 1, call: 2}, 3, win, false)
	if err != nil {
		t.Fatalf("attempt error: %v", err)
	}
	if !done || !rep.Solved || len(rep.Flags) == 0 || rep.Flags[0] != "flag{oob_index_control}" {
		t.Fatalf("write->call should recover the flag; done=%v solved=%v flags=%v", done, rep.Solved, rep.Flags)
	}
	if rep.Winning == nil || rep.Winning.Strategy != "oob_index_control" {
		t.Errorf("winning strategy = %+v, want oob_index_control", rep.Winning)
	}
}

// oobPieScript is a stateful fake of the full PIE last_call shape: a read action
// discloses a table entry (a rebased code pointer), a set writes a value, a call
// invokes the entry. It discloses the flag only when the value written equals the
// rebased win address AND the call targets the index that was overwritten — so a
// pass proves the chain leaked the base, rebased win correctly, wrote it, and
// redirected the call to it.
type oobPieScript struct {
	menu              string
	base, symOff, win uint64 // leak = base+symOff; expected write = base+win
	flag              string
	mode              string
	setIndex          int
	setVal            uint64
	setOK             bool
	next              string
}

func (o *oobPieScript) Send(b []byte) error {
	t := strings.TrimSpace(string(b))
	switch o.mode {
	case "", "menu":
		switch t {
		case "1": // set
			o.mode, o.next = "set_index", "index: "
		case "2": // call
			o.mode, o.next = "call_index", "index: "
		case "3": // read
			o.mode, o.next = "read_index", "index: "
		default:
			o.next = o.menu
		}
	case "read_index":
		o.mode = "menu"
		o.next = fmt.Sprintf("entry = %#x\n", o.base+o.symOff) // disclose a rebased code pointer
	case "set_index":
		o.setIndex, _ = strconv.Atoi(t)
		o.mode, o.next = "set_value", "value: "
	case "set_value":
		if v, err := strconv.ParseUint(t, 0, 64); err == nil {
			o.setVal, o.setOK = v, true
		}
		o.mode, o.next = "menu", o.menu
	case "call_index":
		ci, _ := strconv.Atoi(t)
		o.mode = "menu"
		if o.setOK && o.setVal == o.base+o.win && ci == o.setIndex {
			o.next = o.flag
		} else {
			o.next = o.menu
		}
	default:
		o.next = ""
	}
	return nil
}
func (o *oobPieScript) SendLine(b []byte) error { return o.Send(b) }
func (o *oobPieScript) RecvUntil([]byte, time.Duration) ([]byte, error) {
	r := o.next
	o.next = ""
	return []byte(r), nil
}
func (o *oobPieScript) RecvUntilIdle(time.Duration) []byte { r := o.next; o.next = ""; return []byte(r) }
func (o *oobPieScript) Received() string                   { return "" }
func (o *oobPieScript) Close() error                       { return nil }

// End to end: the leak-driven PIE chain reads a table entry to recover the image
// base, rebases win, writes it, and calls the entry — a flag no fixed-address
// strategy could reach on a PIE target, and which the fake discloses only for the
// exact leak->rebase->write->call sequence.
func TestOOBPieLeakWriteCallSolves(t *testing.T) {
	ex, _ := extract.New("")
	base := uint64(0x5555_5555_5000)
	syms := map[string]uint64{"bye": 0x11c9, "win": 0x1234}
	sess := &oobPieScript{
		menu: "1. set\n2. call\n3. show\n", base: base, symOff: syms["bye"], win: syms["win"],
		flag: "flag{oob_pie_last_call}\n", next: "1. set\n2. call\n3. show\n",
	}
	tc := &TargetContext{Target: Target{Bits: 64}}
	rep := &Report{Attempts: []Attempt{}, Flags: []string{}}
	s := &solver{ex: ex, path: "/tmp/vuln", remote: "r:1", report: rep, exec: &oobExecutor{s: sess}, tc: tc}

	done, err := s.oobPieLeakWriteCall(context.Background(), oobMenu{set: 1, call: 2, read: 3}, 0, syms["win"], false, syms)
	if err != nil {
		t.Fatalf("attempt error: %v", err)
	}
	if !done || !rep.Solved || len(rep.Flags) == 0 || rep.Flags[0] != "flag{oob_pie_last_call}" {
		t.Fatalf("pie chain should recover the flag; done=%v solved=%v flags=%v", done, rep.Solved, rep.Flags)
	}
	if tc.Knowledge.PIEBase == nil || *tc.Knowledge.PIEBase != base {
		t.Errorf("PIE base not established: %v", tc.Knowledge.PIEBase)
	}
	if rep.Winning == nil || rep.Winning.Strategy != "oob_index_pie_control" {
		t.Errorf("winning strategy = %+v, want oob_index_pie_control", rep.Winning)
	}
}

// A mismatched call index (or wrong value) must NOT be reported as a solve — the
// oracle stays honest.
func TestOOBWriteThenCallNoFalsePositive(t *testing.T) {
	ex, _ := extract.New("")
	win := uint64(0x401256)
	menu := "1. set\n2. call\n"
	// The fake only flags when call index == set index; here the strategy writes
	// at index 3 but we check that a wrong win value is rejected: pass a value the
	// fake will not match by lying about win via a different address.
	sess := &oobScript{menu: menu, win: 0xdead, flag: "flag{nope}\n", next: menu}
	rep := &Report{Attempts: []Attempt{}, Flags: []string{}}
	s := &solver{ex: ex, path: "/tmp/vuln", remote: "r:1", report: rep, exec: &oobExecutor{s: sess}, tc: &TargetContext{Target: Target{Bits: 64}}}

	done, err := s.oobWriteThenCall(context.Background(), oobMenu{set: 1, call: 2}, 3, win, false)
	if err != nil {
		t.Fatalf("attempt error: %v", err)
	}
	if done || rep.Solved {
		t.Fatalf("a write whose value != the invoked pointer must not be a solve; done=%v solved=%v", done, rep.Solved)
	}
}

// parseOneGadgetRaw accepts `one_gadget --raw` output (whitespace-separated
// decimal or hex offsets), de-duplicates, and drops implausibly small values.
func TestParseOneGadgetRaw(t *testing.T) {
	got := parseOneGadgetRaw("324293 0x4f432  324293\n0x10a41c\n0x5\n")
	want := []uint64{324293, 0x4f432, 0x10a41c}
	if len(got) != len(want) {
		t.Fatalf("parsed %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("offset %d = %#x, want %#x", i, got[i], want[i])
		}
	}
}

// End to end (inner attempt): the one-gadget chain reads a libc pointer to recover
// the libc base, rebases a one-gadget, writes it into the called entry, and calls
// it. The fake discloses the flag only when the value written equals the rebased
// one-gadget and the call lands on the overwritten index — proving the leak,
// rebase, write and call all composed, with the external tool's offset supplied
// directly (as the strategy supplies it from one_gadget before this inner call).
func TestOOBOneGadgetWriteCallSolves(t *testing.T) {
	ex, _ := extract.New("")
	libcBase := uint64(0x7f88_0000_0000)
	libcSyms := map[string]uint64{"puts": 0x80ed0, "system": 0x50d60}
	gadgetOff := uint64(0xe3b01)
	// The table entry discloses a libc pointer (puts); the write must equal
	// libcBase+gadgetOff. oobPieScript's shape (leak=base+symOff, expect=base+win)
	// fits exactly with win:=gadgetOff.
	sess := &oobPieScript{
		menu: "1. set\n2. call\n3. show\n", base: libcBase, symOff: libcSyms["puts"], win: gadgetOff,
		flag: "flag{oob_one_gadget}\n", next: "1. set\n2. call\n3. show\n",
	}
	tc := &TargetContext{Target: Target{Bits: 64}}
	rep := &Report{Attempts: []Attempt{}, Flags: []string{}}
	s := &solver{ex: ex, path: "/tmp/vuln", remote: "r:1", report: rep, exec: &oobExecutor{s: sess}, tc: tc}

	done, err := s.oobOneGadgetWriteCall(context.Background(), oobMenu{set: 1, call: 2, read: 3}, 0, gadgetOff, false, libcSyms)
	if err != nil {
		t.Fatalf("attempt error: %v", err)
	}
	if !done || !rep.Solved || len(rep.Flags) == 0 || rep.Flags[0] != "flag{oob_one_gadget}" {
		t.Fatalf("one-gadget chain should recover the flag; done=%v solved=%v flags=%v", done, rep.Solved, rep.Flags)
	}
	if tc.Knowledge.LibcBase == nil || *tc.Knowledge.LibcBase != libcBase {
		t.Errorf("libc base not established: %v", tc.Knowledge.LibcBase)
	}
	if rep.Winning == nil || rep.Winning.Strategy != "oob_index_one_gadget" {
		t.Errorf("winning strategy = %+v, want oob_index_one_gadget", rep.Winning)
	}
}
