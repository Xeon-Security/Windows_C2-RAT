package main

import "testing"

func TestNeedsElevation(t *testing.T) {
	cases := []struct{ elevated, retried, want bool }{
		{false, false, true},
		{false, true, false},
		{true, false, false},
		{true, true, false},
	}
	for _, c := range cases {
		if got := needsElevation(c.elevated, c.retried); got != c.want {
			t.Errorf("needsElevation(%v,%v) = %v, want %v", c.elevated, c.retried, got, c.want)
		}
	}
}

func TestQuoteArgs(t *testing.T) {
	if got, want := quoteArgs([]string{"-server", "192.168.204.128"}), `"-server" "192.168.204.128"`; got != want {
		t.Fatalf("quoteArgs = %q, want %q", got, want)
	}
	if got := quoteArgs(nil); got != "" {
		t.Fatalf("quoteArgs(nil) = %q", got)
	}
}