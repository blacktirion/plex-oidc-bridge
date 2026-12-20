package main

import "testing"

func TestParseServerIDs(t *testing.T) {
	ids := parseServerIDs(" ABC123 , def456,,  ")
	if len(ids) != 2 || !ids["abc123"] || !ids["def456"] {
		t.Fatalf("unexpected ids: %v", ids)
	}
	if len(parseServerIDs("")) != 0 {
		t.Fatal("empty value should yield no ids")
	}
}

func TestMatchesAllowedServer(t *testing.T) {
	allowed := parseServerIDs("server-a,server-b")
	cases := []struct {
		name      string
		resources []plexResource
		want      bool
	}{
		{"no resources", nil, false},
		{"owned match", []plexResource{{ClientIdentifier: "server-a", Provides: "server", Owned: true}}, true},
		{"shared match, mixed case", []plexResource{{ClientIdentifier: "SERVER-B", Provides: "server"}}, true},
		{"multi-role provides", []plexResource{{ClientIdentifier: "server-b", Provides: "client,server,player"}}, true},
		{"other server only", []plexResource{{ClientIdentifier: "stranger", Provides: "server", Owned: true}}, false},
		{"matching id but not a server", []plexResource{{ClientIdentifier: "server-a", Provides: "client,player"}}, false},
		{"substring of provides is not enough", []plexResource{{ClientIdentifier: "server-a", Provides: "serverless"}}, false},
		{"one of many", []plexResource{
			{ClientIdentifier: "phone", Provides: "client,player"},
			{ClientIdentifier: "stranger", Provides: "server"},
			{ClientIdentifier: "server-a", Provides: "server"},
		}, true},
	}
	for _, c := range cases {
		if got := matchesAllowedServer(c.resources, allowed); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
