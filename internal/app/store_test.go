package app

import (
	"context"
	"errors"
	"testing"
)

func TestGenerateShortCodeCompatibility(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		secret    string
		id        int64
		collision int
		want      string
	}{
		{name: "first ID", secret: "secret", id: 1, want: "EKnB6iOY"},
		{name: "later ID", secret: "secret", id: 42, want: "vVDXCJzk"},
		{name: "collision", secret: "secret", id: 42, collision: 7, want: "J9TLcxiZ"},
		{name: "configured secret", secret: "abcdefghijklmnopqrstuvwxyz123456", id: 1, want: "7VGX3rir"},
		{name: "large ID", secret: "abcdefghijklmnopqrstuvwxyz123456", id: 999999999, collision: 15, want: "OwuaWm7M"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := generateShortCode(test.secret, test.id, test.collision); got != test.want {
				t.Fatalf("generateShortCode() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestStoreResolveAndUpdate(t *testing.T) {
	t.Parallel()
	store := testStore(t)
	ctx := context.Background()

	created, err := store.CreateLink(ctx, "https://example.com/original", "abcdefghijklmnopqrstuvwxyz123456")
	if err != nil {
		t.Fatalf("CreateLink: %v", err)
	}

	targetURL, enabled, err := store.ResolveLink(ctx, created.Code)
	if err != nil {
		t.Fatalf("ResolveLink: %v", err)
	}
	if targetURL != created.TargetURL || !enabled {
		t.Fatalf("ResolveLink = (%q, %t), want (%q, true)", targetURL, enabled, created.TargetURL)
	}

	updated, err := store.UpdateLink(ctx, created.Code, "https://example.com/updated", false)
	if err != nil {
		t.Fatalf("UpdateLink: %v", err)
	}
	if updated.ID != created.ID || updated.Code != created.Code || updated.TargetURL != "https://example.com/updated" || updated.Enabled {
		t.Fatalf("UpdateLink returned unexpected link: %+v", updated)
	}

	targetURL, enabled, err = store.ResolveLink(ctx, created.Code)
	if err != nil {
		t.Fatalf("ResolveLink after update: %v", err)
	}
	if targetURL != updated.TargetURL || enabled {
		t.Fatalf("ResolveLink after update = (%q, %t), want (%q, false)", targetURL, enabled, updated.TargetURL)
	}
}

func TestStoreMissingLink(t *testing.T) {
	t.Parallel()
	store := testStore(t)
	ctx := context.Background()

	if _, _, err := store.ResolveLink(ctx, "00000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ResolveLink error = %v, want ErrNotFound", err)
	}
	if _, err := store.UpdateLink(ctx, "00000000", "https://example.com", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateLink error = %v, want ErrNotFound", err)
	}
}
