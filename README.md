# authn

Request authentication building blocks for `net/http`, standard library only.

- `Authenticator` recognises the caller: a zero `Subject` with a nil error means "no credentials of this kind", a non-nil error means "credentials present but invalid".
- `AnyOf` tries authenticators in order; the first subject wins and the first error stops the search.
- `Middleware` turns a `Subject` into your own auth context and stores it in the request context; `From` reads it back.

```go
type UserCtx struct{ ID string }

build := func(ctx context.Context, s authn.Subject) (UserCtx, error) {
	// Look the user up; wrap authn.ErrUnauthenticated for suspended/deleted accounts (-> 401).
	return UserCtx{ID: s.ID}, nil
}

auth := authn.AnyOf(session.NewAuthenticator(sm), apikey.NewAuthenticator("myapp", keys))
mux.Handle("/api/", authn.Middleware(auth, build, true)(api))

// in a handler
u, ok := authn.From[UserCtx](r.Context())
```

Responses are `401`/`500` with the standard status text; internal errors are never echoed.
