package main

import "testing"

func TestIPRE(t *testing.T) {
	cases := []struct{ in, want string }{
		{" IPv4 Address. . . . . . . . . . . : 192.168.1.5", "192.168.1.5"},
		{" IPv4 Address. . . . . . . . . . . : 10.0.0.5", "10.0.0.5"},
		{" IPv4 Address. . . . . . . . . . . : 172.16.5.5", "172.16.5.5"},
		{" IPv4 Address. . . . . . . . . . . : 8.8.8.8", ""},
		{" IPv4 Address. . . . . . . . . . . : 172.32.0.1", ""},
	}
	for _, c := range cases {
		if got := ipRE.FindString(c.in); got != c.want {
			t.Errorf("FindString(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
