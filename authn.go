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
// acceptable. Middleware answers 401 for any error wrapping it.
var ErrUnauthenticated = errors.New("unauthenticated")

// Subject identifies the caller. Method namespaces ID, because the same ID
// string can mean different things per method (e.g. a user vs a device).
type Subject struct {
	Method string
	ID     string
}

// IsZero reports whether s carries no identity.
func (s Subject) IsZero() bool { return s == Subject{} }

// Authenticator recognises the caller of a request.
//
// A zero Subject with a nil error means no credentials of this kind were
// present, so another Authenticator may try. A non-nil error means credentials
// were present but invalid.
type Authenticator interface {
	Authenticate(r *http.Request) (Subject, error)
}

// AuthenticatorFunc adapts a function to Authenticator.
type AuthenticatorFunc func(r *http.Request) (Subject, error)

// Authenticate calls f.
func (f AuthenticatorFunc) Authenticate(r *http.Request) (Subject, error) { return f(r) }

// AnyOf tries each authenticator in order. The first non-zero Subject wins. The
// first error stops the search: invalid credentials must not fall through to a
// more permissive method.
func AnyOf(a ...Authenticator) Authenticator {
	return AuthenticatorFunc(func(r *http.Request) (Subject, error) {
		for _, auth := range a {
			s, err := auth.Authenticate(r)
			if err != nil {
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
// Authentication failures and a build error wrapping ErrUnauthenticated (say, a
// suspended user) yield 401; any other build error yields 500. When required is
// false, anonymous requests reach next without a value. Error text is never
// written to the response.
func Middleware[C any](a Authenticator, build func(ctx context.Context, s Subject) (C, error), required bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s, err := a.Authenticate(r)
			if err != nil {
				fail(w, http.StatusUnauthorized)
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
			switch {
			case errors.Is(err, ErrUnauthenticated):
				fail(w, http.StatusUnauthorized)
			case err != nil:
				fail(w, http.StatusInternalServerError)
			default:
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey[C]{}, c)))
			}
		})
	}
}

// From returns the auth context stored by Middleware.
func From[C any](ctx context.Context) (C, bool) {
	c, ok := ctx.Value(ctxKey[C]{}).(C)
	return c, ok
}

func fail(w http.ResponseWriter, code int) {
	http.Error(w, http.StatusText(code), code)
}
