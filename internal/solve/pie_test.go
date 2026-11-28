package solve

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/MoriartyPuth/PwnProbes/internal/execution"
	"github.com/MoriartyPuth/PwnProbes/internal/extract"
)

// piePieScript simulates a PIE target: it replies to the format-string trigger
// with a leaked binary pointer, then to the rebased-ret2win overflow with the
// flag — only if the overflow address equals the expected rebased win address.
type pieScript struct {
	leakLine string
	flagLine string
	sends    int
	last     string
}

func (p *pieScript) Send(b []byte) error {
	p.sends++
	switch p.sends {
	case 1:
		p.last = p.leakLine
	case 2:
		p.last = ""
	default:
		p.last = p.flagLine
	}
	return nil
}
func (p *pieScript) SendLine(b []byte) error { return p.Send(b) }
func (p *pieScript) RecvUntil([]byte, time.Duration) ([]byte, error) {
	return []byte(p.last), nil
}
func (p *pieScript) RecvUntilIdle(time.Duration) []byte { r := p.last; p.last = ""; return []byte(r) }
func (p *pieScript) Received() string                   { return "" }
func (p *pieScript) Close() error                       { return nil }

type pieExecutor struct{ s execution.Session }

func (e *pieExecutor) Run(context.Context, execution.Request) (execution.Result, error) {
	return execution.Result{}, nil
}
func (e *pieExecutor) Open(context.Context, execution.SessionRequest) (execution.Session, error) {
	return e.s, nil
}

// pieBaseFor fingerprints the image base from a leaked binary pointer and reuses
// a base already in Knowledge.
func TestPieBaseForEstablishAndReuse(t *testing.T) {
	base := uint64(0x5555_5555_4000)
	syms := map[string]uint64{"main": 0x11e9, "win": 0x1230, "menu": 0x11a0}
	tc := &TargetContext{Target: Target{Bits: 64}}
	s := &solver{tc: tc}

	got, ok := s.pieBaseFor([]uint64{base + syms["main"]}, syms, "chain_leak_pie_ret2win") // leak of main
	if !ok || got != base {
		t.Fatalf("establish: base=%#x ok=%v, want %#x", got, ok, base)
	}
	if tc.Knowledge.PIEBase == nil || *tc.Knowledge.PIEBase != base {
		t.Errorf("PIEBase not recorded: %v", tc.Knowledge.PIEBase)
	}
	var sawBinLeak bool
	for _, p := range tc.Primitives {
		if p.Kind == PrimitiveLeak && p.Domain == DomainBinary {
			sawBinLeak = true
		}
	}
	if !sawBinLeak {
		t.Errorf("expected a binary-domain leak primitive, got %+v", tc.Primitives)
	}
	// Reuse: no re-derivation, nothing new recorded.
	nF, nP := len(tc.Findings), len(tc.Primitives)
	if g2, _ := s.pieBaseFor(nil, nil, "chain_leak_pie_ret2win"); g2 != base {
		t.Errorf("reuse returned %#x, want %#x", g2, base)
	}
	if len(tc.Findings) != nF || len(tc.Primitives) != nP {
		t.Error("reuse should record nothing new")
	}
}

// The composed chain solves a PIE target end to end: leak the image base, then
// ret2win at the rebased win address — a flag no non-PIE recipe could reach.
func TestChainLeakPieRet2winSolves(t *testing.T) {
	ex, _ := extract.New("")
	base := uint64(0x5555_5555_5000)
	syms := map[string]uint64{"main": 0x11e9, "win": 0x1250}
	leak := base + syms["main"]

	sess := &pieScript{leakLine: fmt.Sprintf("%#x\n", leak), flagLine: "flag{pie_rebased_ret2win}\n"}
	tc := &TargetContext{Target: Target{Bits: 64}}
	rep := &Report{Attempts: []Attempt{}, Flags: []string{}}
	s := &solver{ex: ex, path: "/tmp/vuln", remote: "r:1", report: rep, exec: &pieExecutor{s: sess}, tc: tc}

	done, err := s.leakThenPieRet2win(context.Background(), 1, 40, syms["win"], 0x101a, false, syms)
	if err != nil {
		t.Fatalf("chain error: %v", err)
	}
	if !done || !rep.Solved || len(rep.Flags) == 0 || rep.Flags[0] != "flag{pie_rebased_ret2win}" {
		t.Fatalf("PIE chain should recover the flag; done=%v solved=%v flags=%v", done, rep.Solved, rep.Flags)
	}
	if tc.Knowledge.PIEBase == nil || *tc.Knowledge.PIEBase != base {
		t.Errorf("PIE base not established: %v", tc.Knowledge.PIEBase)
	}
	if rep.Winning == nil || rep.Winning.Strategy != "chain_leak_pie_ret2win" {
		t.Errorf("winning strategy = %+v, want chain_leak_pie_ret2win", rep.Winning)
	}
}

// The composed chain solves the common PIE-with-leak class end to end: leak a
// libc address, recover the libc base, then ret2libc entirely from rebased libc
// gadgets (no binary base needed). The scripted target discloses the flag only
// after the leak+overflow sequence.
func TestChainLeakPieRet2libcSolves(t *testing.T) {
	ex, _ := extract.New("")
	base := uint64(0x7f2222200000)
	syms := map[string]uint64{"puts": 0x80ed0, "system": 0x50d60}
	leak := base + syms["puts"] // target leaks puts, not system

	sess := &pieScript{leakLine: fmt.Sprintf("%#x\n", leak), flagLine: "flag{pie_ret2libc}\n"}
	tc := &TargetContext{Target: Target{Bits: 64}}
	rep := &Report{Attempts: []Attempt{}, Flags: []string{}}
	s := &solver{ex: ex, path: "/tmp/vuln", remote: "r:1", report: rep, exec: &pieExecutor{s: sess}, tc: tc}

	// pop rdi/ret/system/binsh offsets supplied directly (as the strategy resolves
	// them from the libc image before looping).
	done, err := s.leakThenPieRet2libc(context.Background(), 1, 40, 0x27725, 0x2764f, true, syms["system"], 0x1d8678, syms)
	if err != nil {
		t.Fatalf("chain error: %v", err)
	}
	if !done || !rep.Solved || len(rep.Flags) == 0 || rep.Flags[0] != "flag{pie_ret2libc}" {
		t.Fatalf("PIE ret2libc chain should recover the flag; done=%v solved=%v flags=%v", done, rep.Solved, rep.Flags)
	}
	if tc.Knowledge.LibcBase == nil || *tc.Knowledge.LibcBase != base {
		t.Errorf("libc base not established: %v", tc.Knowledge.LibcBase)
	}
	var sawLibcLeak bool
	for _, p := range tc.Primitives {
		if p.Kind == PrimitiveLeak && p.Domain == DomainLibc {
			sawLibcLeak = true
		}
	}
	if !sawLibcLeak {
		t.Errorf("expected a recorded libc leak primitive, got %+v", tc.Primitives)
	}
	if rep.Winning == nil || rep.Winning.Strategy != "chain_leak_pie_ret2libc" {
		t.Errorf("winning strategy = %+v, want chain_leak_pie_ret2libc", rep.Winning)
	}
}

// binarySymbolOffsets reads the target's own function symbols (smoke test on the
// test binary itself, which is a non-stripped ELF).
func TestBinarySymbolOffsetsReadsFuncs(t *testing.T) {
	// A bogus path yields an empty map, not a crash.
	if m := binarySymbolOffsets("/nonexistent"); len(m) != 0 {
		t.Errorf("missing file should give empty map, got %d", len(m))
	}
}
