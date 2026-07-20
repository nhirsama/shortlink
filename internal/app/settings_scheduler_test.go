package app

import (
	"testing"
	"time"
)

func TestCleanupDueUsesConfiguredHourAndLocalCalendarDay(t *testing.T) {
	location := time.FixedZone("test-local", 9*60*60)
	now := time.Date(2026, time.July, 20, 3, 15, 0, 0, location)

	tests := []struct {
		name        string
		lastAttempt time.Time
		cleanupHour int
		want        bool
	}{
		{
			name:        "new day after configured hour",
			lastAttempt: time.Date(2026, time.July, 19, 23, 59, 0, 0, location),
			cleanupHour: 3,
			want:        true,
		},
		{
			name:        "same day is not attempted twice",
			lastAttempt: time.Date(2026, time.July, 20, 0, 1, 0, 0, location),
			cleanupHour: 3,
			want:        false,
		},
		{
			name:        "new day before configured hour",
			lastAttempt: time.Date(2026, time.July, 19, 23, 59, 0, 0, location),
			cleanupHour: 4,
			want:        false,
		},
		{
			name:        "changed earlier hour is immediately due",
			lastAttempt: time.Date(2026, time.July, 19, 23, 59, 0, 0, location),
			cleanupHour: 1,
			want:        true,
		},
		{
			name:        "same local day across zones",
			lastAttempt: time.Date(2026, time.July, 19, 18, 15, 0, 0, time.UTC),
			cleanupHour: 3,
			want:        false,
		},
		{
			name:        "invalid hour",
			lastAttempt: time.Date(2026, time.July, 19, 23, 59, 0, 0, location),
			cleanupHour: 24,
			want:        false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := cleanupDue(now, test.lastAttempt, test.cleanupHour); got != test.want {
				t.Fatalf("cleanupDue() = %t, want %t", got, test.want)
			}
		})
	}
}
