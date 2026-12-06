// Package authn defines how a request is authenticated and how the result
// reaches handlers. Credential kinds (session, API key, ...) live in their own
// modules and only implement Authenticator.
package authn

import (
	"context"
	"errors"
	"net/http"
)

// ErrUnauthenticated marks a credential, or the account behind it, as not
// acceptable. Middleware answers 401 for any error wrapping it; every other
// error is an infrastructure failure and answers 500.
var ErrUnauthenticated = errors.New("unauthenticated")

// errEmptyID is deliberately not an ErrUnauthenticated: an authenticator that
// reports a method without an owner is buggy, not presented with a bad credential.
var errEmptyID = errors.New("authn: authenticator returned a subject with an empty ID")

// Subject identifies the caller. Method namespaces ID, because the same ID
// string can mean different things per method (e.g. a user vs a device).
// Method may be empty; build should reject methods it does not recognise.
type Subject struct {
	Method string
	ID     string
}

// IsZero reports whether s carries no identity.
func (s Subject) IsZero() bool { return s == Subject{} }

// check rejects a Subject that looks authenticated (Method set) but is nobody.
func (s Subject) check() error {
	if s.Method != "" && s.ID == "" {
		return errEmptyID
	}
	return nil
}

// Authenticator recognises the caller of a request.
//
// A zero Subject with a nil error means no credentials of this kind were
// present, so another Authenticator may try. A non-nil error wrapping
// ErrUnauthenticated means credentials were present but not acceptable (401);
// any other error means they could not be checked (500).
type Authenticator interface {
	Authenticate(r *http.Request) (Subject, error)
}

// AuthenticatorFunc adapts a function to Authenticator.
type AuthenticatorFunc func(r *http.Request) (Subject, error)

// Authenticate calls f.
func (f AuthenticatorFunc) Authenticate(r *http.Request) (Subject, error) { return f(r) }

// AnyOf tries each authenticator in order. The first non-zero Subject wins. The
// first error stops the search: invalid credentials must not fall through to a
// more permissive method. A Subject with a Method but an empty ID is an error.
// It panics on a nil entry, which is a programmer error.
func AnyOf(a ...Authenticator) Authenticator {
	for _, auth := range a {
		if auth == nil {
			panic("authn: AnyOf requires non-nil authenticators")
		}
	}
	return AuthenticatorFunc(func(r *http.Request) (Subject, error) {
		for _, auth := range a {
			s, err := auth.Authenticate(r)
			if err != nil {
				return Subject{}, err
			}
			if err := s.check(); err != nil {
				return Subject{}, err
			}
			if !s.IsZero() {
				return s, nil
			}
		}
		return Subject{}, nil
	})
}

type ctxKey[C any] struct{}

// Middleware authenticates the request and stores the application's auth
// context C, produced by build, in the request context.
//
// An Authenticate or build error wrapping ErrUnauthenticated (say, a suspended
// user) yields 401; any other error, or a Subject with a Method but an empty ID,
// yields 500, so an outage is not mistaken for a bad credential. When required
// is false, anonymous requests reach next without a value. Error text is never
// written to the response. It panics if a or build is nil, which is a
// programmer error.
func Middleware[C any](a Authenticator, build func(ctx context.Context, s Subject) (C, error), required bool) func(http.Handler) http.Handler {
	if a == nil || build == nil {
		panic("authn: Middleware requires a non-nil authenticator and build")
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s, err := a.Authenticate(r)
			if err == nil {
				err = s.check()
			}
			if err != nil {
				fail(w, statusFor(err))
				return
			}
			if s.IsZero() {
				if required {
					fail(w, http.StatusUnauthorized)
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			c, err := build(r.Context(), s)
			if err != nil {
				fail(w, statusFor(err))
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey[C]{}, c)))
		})
	}
}

// From returns the auth context stored by Middleware.
func From[C any](ctx context.Context) (C, bool) {
	c, ok := ctx.Value(ctxKey[C]{}).(C)
	return c, ok
}

func statusFor(err error) int {
	if errors.Is(err, ErrUnauthenticated) {
		return http.StatusUnauthorized
	}
	return http.StatusInternalServerError
}

func fail(w http.ResponseWriter, code int) {
	http.Error(w, http.StatusText(code), code)
}
