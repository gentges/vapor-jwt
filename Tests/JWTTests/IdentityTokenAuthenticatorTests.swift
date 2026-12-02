import HTTPTypes
import JWT
import JWTKit
import Testing
import Vapor
import VaporTesting

private struct AuthIdentityToken: JWTIdentityToken, Authenticatable {
    enum CodingKeys: String, CodingKey {
        case audience = "aud"
        case subject = "sub"
    }

    let audience: AudienceClaim
    let subject: SubjectClaim

    func verify(using _: some JWTAlgorithm) async throws {}
}

@Suite("Identity token authentication")
struct IdentityTokenAuthenticatorTests {
    @Test("Audience-aware authenticator rejects a token for another client")
    func audienceAwareAuthenticator() async throws {
        try await withApp { app in
            let jwt = JWTService(application: app)
            await jwt.keys.add(
                hmac: "a-string-secret-at-least-256-bits-long",
                digestAlgorithm: .sha256
            )

            let protected = app.grouped(
                AuthIdentityToken.authenticator(using: jwt, expectedAudiences: ["client-one", "client-two"]),
                AuthIdentityToken.guardMiddleware()
            )
            protected.get("identity") { _ in HTTPResponse.Status.ok }
            let singleAudience = app.grouped(
                AuthIdentityToken.authenticator(keys: jwt.keys, expectedAudience: "client-one"),
                AuthIdentityToken.guardMiddleware()
            )
            singleAudience.get("identity-single") { _ in HTTPResponse.Status.ok }

            let accepted = try await jwt.keys.sign(
                AuthIdentityToken(audience: "client-two", subject: "user")
            )
            let rejected = try await jwt.keys.sign(
                AuthIdentityToken(audience: "other-client", subject: "user")
            )
            let singleAccepted = try await jwt.keys.sign(
                AuthIdentityToken(audience: "client-one", subject: "user")
            )

            try await app.testing { client in
                let acceptedResponse = try await client.get("identity", headers: [.authorization: "Bearer \(accepted)"])
                #expect(acceptedResponse.status == .ok)

                let rejectedResponse = try await client.get("identity", headers: [.authorization: "Bearer \(rejected)"])
                #expect(rejectedResponse.status == .unauthorized)

                let singleAcceptedResponse = try await client.get("identity-single", headers: [.authorization: "Bearer \(singleAccepted)"])
                #expect(singleAcceptedResponse.status == .ok)

                let singleRejectedResponse = try await client.get("identity-single", headers: [.authorization: "Bearer \(accepted)"])
                #expect(singleRejectedResponse.status == .unauthorized)
            }
        }
    }

    @Test("Generic identity-token authenticator remains audience-free for compatibility")
    func genericAuthenticatorCompatibility() async throws {
        try await withApp { app in
            let jwt = JWTService(application: app)
            await jwt.keys.add(
                hmac: "a-string-secret-at-least-256-bits-long",
                digestAlgorithm: .sha256
            )

            func genericAuthenticator<Payload: JWTPayload & Authenticatable>(
                _: Payload.Type,
                using jwt: JWTService
            ) -> any RequestAuthenticator {
                Payload.authenticator(using: jwt)
            }
            let compatible = app.grouped(
                genericAuthenticator(AuthIdentityToken.self, using: jwt),
                AuthIdentityToken.guardMiddleware()
            )
            compatible.get("identity-compatible") { _ in HTTPResponse.Status.ok }

            let token = try await jwt.keys.sign(
                AuthIdentityToken(audience: "another-client", subject: "user")
            )
            try await app.testing { client in
                let response = try await client.get("identity-compatible", headers: [.authorization: "Bearer \(token)"])
                #expect(response.status == .ok)
            }
        }
    }
}
