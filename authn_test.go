package authn_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rum-go-framework/authn"
)

type userCtx struct{ ID string }

func fixed(s authn.Subject, err error) authn.Authenticator {
	return authn.AuthenticatorFunc(func(*http.Request) (authn.Subject, error) { return s, err })
}

func counting(n *int, a authn.Authenticator) authn.Authenticator {
	return authn.AuthenticatorFunc(func(r *http.Request) (authn.Subject, error) {
		*n++
		return a.Authenticate(r)
	})
}

func TestSubjectIsZero(t *testing.T) {
	tests := []struct {
		s    authn.Subject
		want bool
	}{
		{authn.Subject{}, true},
		{authn.Subject{Method: "session"}, false},
		{authn.Subject{ID: "1"}, false},
	}
	for _, tt := range tests {
		if got := tt.s.IsZero(); got != tt.want {
			t.Errorf("%+v.IsZero() = %v, want %v", tt.s, got, tt.want)
		}
	}
}

func TestAnyOf(t *testing.T) {
	a := authn.Subject{Method: "a", ID: "1"}
	b := authn.Subject{Method: "b", ID: "2"}
	boom := errors.New("invalid")

	tests := []struct {
		name      string
		auths     []authn.Authenticator
		want      authn.Subject
		wantErr   error
		wantCalls int
	}{
		{"empty", nil, authn.Subject{}, nil, 0},
		{"none present", []authn.Authenticator{fixed(authn.Subject{}, nil), fixed(authn.Subject{}, nil)}, authn.Subject{}, nil, 2},
		{"first wins", []authn.Authenticator{fixed(a, nil), fixed(b, nil)}, a, nil, 1},
		{"skips absent", []authn.Authenticator{fixed(authn.Subject{}, nil), fixed(b, nil)}, b, nil, 2},
		{"error stops before later match", []authn.Authenticator{fixed(authn.Subject{}, boom), fixed(b, nil)}, authn.Subject{}, boom, 1},
		{"match before error never errors", []authn.Authenticator{fixed(a, nil), fixed(authn.Subject{}, boom)}, a, nil, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls int
			wrapped := make([]authn.Authenticator, len(tt.auths))
			for i, auth := range tt.auths {
				wrapped[i] = counting(&calls, auth)
			}

			got, err := authn.AnyOf(wrapped...).Authenticate(httptest.NewRequest("GET", "/", nil))

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("subject = %+v, want %+v", got, tt.want)
			}
			if calls != tt.wantCalls {
				t.Errorf("authenticators called = %d, want %d", calls, tt.wantCalls)
			}
		})
	}
}

func TestMiddleware(t *testing.T) {
	s := authn.Subject{Method: "session", ID: "u1"}
	okBuild := func(_ context.Context, s authn.Subject) (userCtx, error) { return userCtx{ID: s.ID}, nil }
	failBuild := func(err error) func(context.Context, authn.Subject) (userCtx, error) {
		return func(context.Context, authn.Subject) (userCtx, error) { return userCtx{}, err }
	}
	secret := errors.New("db password=hunter2")

	tests := []struct {
		name       string
		auth       authn.Authenticator
		build      func(context.Context, authn.Subject) (userCtx, error)
		required   bool
		wantCode   int
		wantCalled bool
		wantCtx    bool
	}{
		{"auth unauthenticated", fixed(authn.Subject{}, fmt.Errorf("bad key: %w", authn.ErrUnauthenticated)), okBuild, false, 401, false, false},
		{"auth infrastructure error", fixed(authn.Subject{}, secret), okBuild, true, 500, false, false},
		{"empty ID with method", fixed(authn.Subject{Method: "x"}, nil), okBuild, false, 500, false, false},
		{"anonymous required", fixed(authn.Subject{}, nil), okBuild, true, 401, false, false},
		{"anonymous optional", fixed(authn.Subject{}, nil), okBuild, false, 200, true, false},
		{"authenticated", fixed(s, nil), okBuild, true, 200, true, true},
		{"build unauthenticated", fixed(s, nil), failBuild(fmt.Errorf("suspended: %w", authn.ErrUnauthenticated)), true, 401, false, false},
		{"build other error", fixed(s, nil), failBuild(secret), true, 500, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var called, hasCtx bool
			var got userCtx
			h := authn.Middleware(tt.auth, tt.build, tt.required)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				called = true
				got, hasCtx = authn.From[userCtx](r.Context())
			}))

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

			if rec.Code != tt.wantCode {
				t.Errorf("code = %d, want %d", rec.Code, tt.wantCode)
			}
			if called != tt.wantCalled {
				t.Errorf("next called = %v, want %v", called, tt.wantCalled)
			}
			if hasCtx != tt.wantCtx {
				t.Errorf("context value present = %v, want %v", hasCtx, tt.wantCtx)
			}
			if tt.wantCtx && got.ID != s.ID {
				t.Errorf("context value = %+v, want ID %q", got, s.ID)
			}
			if rec.Code >= 400 {
				if want := http.StatusText(rec.Code) + "\n"; rec.Body.String() != want {
					t.Errorf("body = %q, want %q", rec.Body.String(), want)
				}
			}
		})
	}
}

func TestFromWithoutMiddleware(t *testing.T) {
	if _, ok := authn.From[userCtx](context.Background()); ok {
		t.Error("From on empty context reported a value")
	}
}

func TestFromIsTypedPerContextType(t *testing.T) {
	type deviceCtx struct{ ID string }
	h := authn.Middleware(fixed(authn.Subject{Method: "m", ID: "1"}, nil),
		func(context.Context, authn.Subject) (userCtx, error) { return userCtx{ID: "1"}, nil }, true)(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if _, ok := authn.From[deviceCtx](r.Context()); ok {
				t.Error("From returned a value for a type that was never stored")
			}
		}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
}

func TestAnyOfRejectsEmptyID(t *testing.T) {
	_, err := authn.AnyOf(fixed(authn.Subject{Method: "x"}, nil)).Authenticate(httptest.NewRequest("GET", "/", nil))
	if err == nil || errors.Is(err, authn.ErrUnauthenticated) {
		t.Errorf("err = %v, want a non-ErrUnauthenticated error", err)
	}
}

func TestPanicsOnNil(t *testing.T) {
	build := func(context.Context, authn.Subject) (userCtx, error) { return userCtx{}, nil }
	tests := map[string]func(){
		"AnyOf entry":      func() { authn.AnyOf(fixed(authn.Subject{}, nil), nil) },
		"Middleware auth":  func() { authn.Middleware[userCtx](nil, build, true) },
		"Middleware build": func() { authn.Middleware[userCtx](fixed(authn.Subject{}, nil), nil, true) },
	}
	for name, f := range tests {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("did not panic")
				}
			}()
			f()
		})
	}
}
