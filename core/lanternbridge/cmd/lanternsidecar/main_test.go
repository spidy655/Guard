package main

import "testing"

func TestIsLoopbackAddress(t *testing.T) {
	tests := []struct {
		address string
		want    bool
	}{
		{"127.0.0.1:1831", true},
		{"127.0.0.1:1832", true},
		{"[::1]:1831", true},
		{"0.0.0.0:1831", false},
		{"192.168.1.2:1831", false},
		{"localhost:1831", false},
		{"127.0.0.1", false},
		{"", false},
	}
	for _, test := range tests {
		t.Run(test.address, func(t *testing.T) {
			if got := isLoopbackAddress(test.address); got != test.want {
				t.Fatalf("isLoopbackAddress(%q) = %v, want %v", test.address, got, test.want)
			}
		})
	}
}

func TestSameEndpointRejectsLanternOwnSocks(t *testing.T) {
	cases := []struct {
		host string
		port int
		want bool
	}{
		{"127.0.0.1", 1831, true},
		{"127.0.0.1", 1080, false},
		{"127.0.0.2", 1831, false},
		{"localhost", 1831, false},
		{"::1", 1831, false},
	}
	for _, c := range cases {
		if got := sameEndpoint(c.host, c.port, "127.0.0.1:1831"); got != c.want {
			t.Errorf("sameEndpoint(%q, %d) = %v, want %v", c.host, c.port, got, c.want)
		}
	}
	if sameEndpoint("127.0.0.1", 1831, "not-an-address") {
		t.Error("an unparseable listener address must never match")
	}
}
