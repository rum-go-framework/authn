# authn

Request authentication building blocks for `net/http`, standard library only. It defines the `Authenticator` contract, a combinator (`AnyOf`) and a middleware that stores your own auth context in the request context. Credential kinds live in sibling modules ([session](https://github.com/rum-go-framework/session), [apikey](https://github.com/rum-go-framework/apikey)) and only implement `Authenticator`.

Use it to answer "who is calling?". It does not decide what the caller may do (authorization), does not issue credentials, and does no CSRF or rate limiting.

## Install

```sh
go get github.com/rum-go-framework/authn
```

## Usage

This example authenticates a made-up header and mounts the middleware on an API route.

```go
package main

import (
	"context"
	"net/http"

	"github.com/rum-go-framework/authn"
)

// UserCtx is the application's auth context.
// authn stores whatever type you pick.
type UserCtx struct{ ID string }

func main() {
	// Any credential kind is an Authenticator.
	// This one reads a made-up header.
	header := authn.AuthenticatorFunc(
		func(r *http.Request) (authn.Subject, error) {
			tok := r.Header.Get("X-Demo-Token")
			switch tok {
			case "":
				// Nothing presented: let others try.
				return authn.Subject{}, nil
			case "secret":
				return authn.Subject{
					Method: "demo", ID: "u1",
				}, nil
			}
			// Presented but invalid.
			return authn.Subject{}, authn.ErrUnauthenticated
		})

	// build runs only for authenticated subjects: load the user
	// and apply account policy. Wrap ErrUnauthenticated for
	// suspended/deleted accounts (401).
	build := func(ctx context.Context, s authn.Subject) (UserCtx, error) {
		return UserCtx{ID: s.ID}, nil
	}

	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := authn.From[UserCtx](r.Context())
		if !ok {
			// Only reachable if required=false.
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Write([]byte("hello " + u.ID))
	})

	mux := http.NewServeMux()
	mux.Handle("/api/", authn.Middleware(header, build, true)(api))
	http.ListenAndServe(":8080", mux)
}
```

The sibling modules combine through `AnyOf`. `sm` is a `*scs.SessionManager`, the API key reads `Authorization: Bearer myapp_...`, and `LoadAndSave` must be outermost.

```go
auth := authn.AnyOf(
	session.NewAuthenticator(sm),
	apikey.NewAuthenticator("myapp", keyStore),
)
handler := sm.LoadAndSave(authn.Middleware(auth, build, true)(api))
```

## API

| Name | Purpose |
| --- | --- |
| `Subject` | Who the caller is (`Method`, `ID`). |
| `Subject.IsZero()` | True when there is no identity. |
| `Authenticator` | Checks one credential kind. |
| `AuthenticatorFunc` | Adapts a function to `Authenticator`. |
| `AnyOf` | Tries authenticators in order. |
| `Middleware` | Authenticates, builds your context, calls next. |
| `From` | Reads your context back from the request. |
| `ErrUnauthenticated` | Credential or account not acceptable (`401`). |

### Subject

```go
type Subject struct{ Method, ID string }
```

`Method` namespaces `ID`: the same string can be a user for one method and a device for another. `IsZero` is true when both fields are empty.

### The Authenticator contract

```go
Authenticate(r *http.Request) (Subject, error)
```

| Return | Meaning |
| --- | --- |
| zero `Subject`, `nil` | Nothing presented. Others may try. |
| non-zero `Subject`, `nil` | Authenticated. |
| error wrapping `ErrUnauthenticated` | Presented but not acceptable (`401`). |
| any other error | Could not be checked, e.g. store outage (`500`). |

A `Subject` with a `Method` but an empty `ID` is invalid: `AnyOf` and `Middleware` treat it as an error (`500`, not `401`). It signals a buggy authenticator rather than a bad credential.

`AnyOf` and `Middleware` panic on a nil authenticator (or nil `build`), which is a programmer error.

### ErrUnauthenticated

Sentinel for "credential or account not acceptable". Only errors wrapping it become `401`.

### AnyOf

```go
func AnyOf(a ...Authenticator) Authenticator
```

The first non-zero `Subject` wins. The first error stops the search and is returned: invalid credentials never fall through to another method.

With no authenticators, or when all report "nothing presented", it returns a zero `Subject` and `nil`.

### Middleware

```go
func Middleware[C any](
	a Authenticator,
	build func(ctx context.Context, s Subject) (C, error),
	required bool,
) func(http.Handler) http.Handler
```

It authenticates, builds your context `C`, stores it and calls the next handler.

| Situation | Result |
| --- | --- |
| `a` returns an error wrapping `ErrUnauthenticated` | `401`, `next` not called |
| `a` returns any other error | `500`, `next` not called |
| `a` returns a `Subject` with a `Method` but an empty `ID` | `500`, `next` not called |
| zero `Subject`, `required` is true | `401` |
| zero `Subject`, `required` is false | `next` is called with no value in the context |
| `build` returns an error wrapping `ErrUnauthenticated` | `401` |
| `build` returns any other error | `500` |
| success | `next` is called with `C` in the context |

Responses use the standard status text (`http.Error`) and never include error text, so internal details do not leak. The middleware does not log the error either; log inside your authenticator or `build` if you need that. No `WWW-Authenticate` header is set.

### From

```go
func From[C any](ctx context.Context) (C, bool)
```

Returns the `C` stored by `Middleware` and whether it was present. It is keyed by the type `C`: `From[UserCtx]` only finds a value stored by a `Middleware[UserCtx]`.

Two middlewares using the same `C` on one request overwrite each other; use distinct types if you need both.

## Concurrency

Authenticators and the middleware are called concurrently, one call per request, and hold no state. Your `Authenticator` and `build` must be safe for concurrent use. Use `r.Context()` for I/O so a cancelled request stops the lookup.

## Anti-patterns

### Mixing up "absent" and "invalid"

Returning an error when the header is simply missing breaks `AnyOf` (the next method never runs). Returning a zero `Subject` and `nil` for a bad credential turns a forged token into an anonymous request, which passes with `required` false.

```go
// Wrong: bad token treated as anonymous.
if !valid(tok) {
	return authn.Subject{}, nil
}

// Right: absent -> zero Subject; present but bad -> error.
if tok == "" {
	return authn.Subject{}, nil
}
if !valid(tok) {
	return authn.Subject{}, authn.ErrUnauthenticated
}
```

### Returning a Subject with an empty ID

`Subject{Method: "x"}` is not zero, but it is nobody: `AnyOf` and `Middleware` reject it with an error (`500`). Check the ID before constructing the `Subject`, as the apikey authenticator does for a store that returns no owner.

### Ignoring ok from From

With `required` false (or if the handler is mounted outside the middleware) there is no value, and you get the zero `C`. Treat `!ok` as anonymous, never as a default user.

```go
// Wrong: zero UserCtx may pass an "ID == ''" check by accident.
u, _ := authn.From[UserCtx](r.Context())

// Right
u, ok := authn.From[UserCtx](r.Context())
if !ok {
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return
}
```

### Using required=false as the only gate

It lets anonymous requests through by design. Protect sensitive routes with `required=true` or an explicit `From` check.

### Reading identity from elsewhere

Authorize on the `C` built from `Subject` (and `Subject.Method` if IDs overlap), not on raw headers, cookies or form fields.

### Assuming order does not matter

`AnyOf` is first-match-wins. A request with a valid session cookie and a bad API key authenticates as the session if the session authenticator is listed first (the key is never checked). It is rejected with `401` if the apikey authenticator is listed first. Pick the order deliberately.

### Expecting build errors to be forgiven

Return `ErrUnauthenticated` (wrapped is fine) for account-level rejections such as suspended users; any other error is a `500`.

### Wrapping infrastructure errors in ErrUnauthenticated

Only errors that wrap `ErrUnauthenticated` become `401`; a failed store lookup answers `500`, so clients do not rotate good credentials during an outage and monitoring sees the failure. Do not wrap a store error with `ErrUnauthenticated` to "fail closed": any non-nil error already fails closed.

### Relying on authn for CSRF

Cookie sessions are sent automatically by browsers; authn does no CSRF protection.

## Testing

There are no test helpers; `AuthenticatorFunc` is enough to stub one:

```go
stub := authn.AuthenticatorFunc(func(*http.Request) (authn.Subject, error) {
	return authn.Subject{Method: "test", ID: "u1"}, nil
})
h := authn.Middleware(stub, build, true)(api)
h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
```
