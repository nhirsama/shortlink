package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStatusRecorder(t *testing.T) {
	t.Parallel()

	t.Run("implicit success", func(t *testing.T) {
		recorder := &statusRecorder{ResponseWriter: httptest.NewRecorder(), status: http.StatusOK}
		if _, err := recorder.Write([]byte("ok")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if recorder.status != http.StatusOK {
			t.Fatalf("status = %d, want %d", recorder.status, http.StatusOK)
		}
	})

	t.Run("first status wins", func(t *testing.T) {
		response := httptest.NewRecorder()
		recorder := &statusRecorder{ResponseWriter: response, status: http.StatusOK}
		recorder.WriteHeader(http.StatusCreated)
		recorder.WriteHeader(http.StatusInternalServerError)
		if recorder.status != http.StatusCreated || response.Code != http.StatusCreated {
			t.Fatalf("statuses = (%d, %d), want (%d, %d)", recorder.status, response.Code, http.StatusCreated, http.StatusCreated)
		}
	})
}

func TestValidShortCode(t *testing.T) {
	t.Parallel()
	tests := map[string]bool{
		"0123Abcz": true,
		"0123-Abc": false,
		"short":    false,
		"密码密码":     false,
	}
	for code, want := range tests {
		if got := validShortCode(code); got != want {
			t.Errorf("validShortCode(%q) = %t, want %t", code, got, want)
		}
	}
}
