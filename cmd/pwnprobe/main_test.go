package main

import (
	"flag"
	"reflect"
	"testing"
	"time"
)

func newTestFlags() *flag.FlagSet {
	f := flag.NewFlagSet("test", flag.ContinueOnError)
	f.Bool("json", false, "")
	f.Duration("timeout", time.Second, "")
	f.String("flag-pattern", "", "")
	return f
}

func TestReorderFlags(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"bare target", []string{"./target"}, []string{"./target"}},
		{"flags before", []string{"--json", "--timeout", "5s", "./target"}, []string{"--json", "--timeout", "5s", "./target"}},
		{"flags after", []string{"./target", "--json"}, []string{"--json", "./target"}},
		{"value flag after", []string{"./target", "--timeout", "5s"}, []string{"--timeout", "5s", "./target"}},
		{"equals form", []string{"./target", "--flag-pattern=a=b"}, []string{"--flag-pattern=a=b", "./target"}},
		{"interspersed", []string{"--json", "./target", "--timeout", "5s"}, []string{"--json", "--timeout", "5s", "./target"}},
		{"terminator", []string{"./target", "--", "--json"}, []string{"./target", "--json"}},
		{"help", []string{"-h"}, []string{"-h"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := reorderFlags(newTestFlags(), tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("reorderFlags(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
