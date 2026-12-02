# ``JWT``

JWT provides integrations between [JWTKit](https://github.com/vapor/jwt-kit) and [Vapor](https://github.com/vapor/vapor) to make it easy to work with JWTs in your Vapor 5 application.

For more details, see the [Vapor Docs](https://docs.vapor.codes/security/jwt/).

## Configuring `JWTService`

Create a ``JWTService`` during application setup and pass it to your routes, controllers, or authenticators:

```swift
let jwt = JWTService(application: app)
await jwt.keys.add(hmac: "a-string-secret-at-least-256-bits-long", digestAlgorithm: .sha256)
```

## Verifying identity tokens

Identity tokens must be verified against the audience identifiers accepted by the application (client IDs for Apple, Google, and Microsoft; project IDs for Firebase). Provider helpers accept `applicationIdentifier`, or use the identifier configured on `jwt.apple`, `jwt.google`, `jwt.microsoft`, or `jwt.firebaseAuth`:

```swift
let token = try await req.jwt(using: jwt).apple.verify(applicationIdentifier: appleClientID)
```

To use `req.jwt(using: jwt).apple.verify()` (or `jwt.apple.verify(req)`) without passing the ID each time, configure it first:

```swift
jwt.apple.applicationIdentifier = appleClientID
```

For an endpoint that accepts several audience identifiers, use `expectedAudiences`:

```swift
let token = try await req.jwt(using: jwt).google.verify(
    expectedAudiences: [webClientID, mobileClientID]
)
```

Generic identity-token verification accepts `expectedAudience` or `expectedAudiences` and checks signatures using keys registered in `jwt.keys`:

```swift
let token = try await req.jwt(using: jwt).verify(
    as: AppleIdentityToken.self,
    expectedAudience: appleClientID
)
```

At least one expected ID must appear in `aud`. Any other audience values must be expected IDs or explicitly trusted through `trustedAdditionalAudiences`.

In Google mobile sign-in, a token requested for a backend server client ID can have that ID in `aud` and the mobile client ID in `azp`. Verify the server client ID as the audience. The default does not restrict `azp`; use `trustedAuthorizedPresenters` on the Google helper if the application needs to restrict presenting clients.

### Authenticating identity tokens

The audience-free `JWTPayload.authenticator(using:)` and `JWTPayload.authenticator(keys:)` use generic verification and do not check the audience. For an identity token type that conforms to `Authenticatable`, when the provider's signing keys are registered in `jwt.keys`, use the audience-aware overload:

```swift
let protected = app.grouped(
    AppleIdentityToken.authenticator(using: jwt, expectedAudience: appleClientID),
    AppleIdentityToken.guardMiddleware()
)
```

If you have a custom ``JWTAuthenticator`` whose `Payload` is an identity token, replace it with a `BearerAuthenticator` that checks the audience. When using a provider helper to fetch its signing keys, call that helper with an expected audience. For example, with an `AppleUser` type conforming to `Authenticatable`:

```swift
struct AppleAuthenticator: BearerAuthenticator {
    let jwt: JWTService
    let clientID: String

    func authenticate(bearer: BearerAuthorization, for request: Request) async throws {
        let token = try await jwt.apple.verify(bearer.token, applicationIdentifier: clientID)
        request.auth.login(AppleUser(subject: token.subject.value))
    }
}
```

If no audience is passed or configured, a provider helper still returns a signature-verified token for compatibility and logs a warning. It does not check that the token was issued for your application, so accepting it as a login is insecure. The audience-free `verify(as:)` and `authenticator(...)` calls on concrete identity token types are deprecated. Calls through a generic `JWTPayload` constraint, including custom ``JWTAuthenticator`` types, receive no compile-time warning; successful verification logs a runtime warning.

Pass either `applicationIdentifier` or `expectedAudiences` in a provider helper call. An explicit audience list overrides an identifier configured on `jwt.<provider>` for that call.
