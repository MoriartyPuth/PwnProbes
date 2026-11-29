package solve

import (
	"fmt"
	"strings"
	"testing"
)

func TestFormatStringPayloadsProbePositionally(t *testing.T) {
	payloads := formatStringPayloads()
	if got, want := len(payloads), MaxStackArgs+2; got != want {
		t.Fatalf("payload count = %d, want %d", got, want)
	}
	if payloads[0].name != "stack_dump" {
		t.Fatalf("first payload = %q, want stack_dump", payloads[0].name)
	}
	if got := strings.Count(payloads[0].payload, "%p"); got != maxStackDumpWords {
		t.Fatalf("stack dump width = %d, want %d", got, maxStackDumpWords)
	}
	if got, want := payloads[len(payloads)-1].name, "leading_string_read"; got != want {
		t.Fatalf("last payload = %q, want %q", got, want)
	}
	var sawNine bool
	for _, p := range payloads {
		if strings.Contains(p.payload, "$s|") {
			t.Fatalf("payload %q batches positional reads; a bad pointer would abort the rest: %q", p.name, p.payload)
		}
		if p.name == "string_read_9" {
			sawNine = true
			if want := fmt.Sprintf("%%9$s\n"); p.payload != want {
				t.Fatalf("string_read_9 payload = %q, want %q", p.payload, want)
			}
		}
	}
	if !sawNine {
		t.Fatal("no individual %9$s payload")
	}
}
