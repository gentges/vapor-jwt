import JWTKit
import Logging
import Vapor

extension JWTPayload where Self: Authenticatable {
    public static func authenticator(keys: JWTKeyCollection) -> any RequestAuthenticator {
        JWTPayloadAuthenticator<Self>(source: .keys(keys))
    }

    public static func authenticator(using jwt: JWTService) -> any RequestAuthenticator {
        JWTPayloadAuthenticator<Self>(source: .service(jwt))
    }
}

extension JWTIdentityToken where Self: Authenticatable {
    /// Authenticates an identity token only when it was issued for this audience.
    public static func authenticator(
        keys: JWTKeyCollection,
        expectedAudience: String,
        trustedAdditionalAudiences: Set<String> = []
    ) -> any RequestAuthenticator {
        JWTIdentityTokenAuthenticator<Self>(
            source: .keys(keys),
            expectedAudiences: [expectedAudience],
            trustedAdditionalAudiences: trustedAdditionalAudiences
        )
    }

    /// Authenticates an identity token only when it was issued for this audience.
    /// The signing keys must be registered in `jwt.keys`.
    public static func authenticator(
        using jwt: JWTService,
        expectedAudience: String,
        trustedAdditionalAudiences: Set<String> = []
    ) -> any RequestAuthenticator {
        JWTIdentityTokenAuthenticator<Self>(
            source: .service(jwt),
            expectedAudiences: [expectedAudience],
            trustedAdditionalAudiences: trustedAdditionalAudiences
        )
    }

    /// Authenticates an identity token for any of the configured audiences.
    public static func authenticator(
        keys: JWTKeyCollection,
        expectedAudiences: some Sequence<String>,
        trustedAdditionalAudiences: Set<String> = []
    ) -> any RequestAuthenticator {
        JWTIdentityTokenAuthenticator<Self>(
            source: .keys(keys),
            expectedAudiences: Set(expectedAudiences),
            trustedAdditionalAudiences: trustedAdditionalAudiences
        )
    }

    /// Authenticates an identity token for any of the configured audiences.
    /// The signing keys must be registered in `jwt.keys`.
    public static func authenticator(
        using jwt: JWTService,
        expectedAudiences: some Sequence<String>,
        trustedAdditionalAudiences: Set<String> = []
    ) -> any RequestAuthenticator {
        JWTIdentityTokenAuthenticator<Self>(
            source: .service(jwt),
            expectedAudiences: Set(expectedAudiences),
            trustedAdditionalAudiences: trustedAdditionalAudiences
        )
    }

    @available(
        *, deprecated,
        message:
            "Identity-token authentication without an audience check is insecure; use authenticator(keys:expectedAudience:) or authenticator(keys:expectedAudiences:)"
    )
    public static func authenticator(keys: JWTKeyCollection) -> any RequestAuthenticator {
        JWTPayloadAuthenticator<Self>(source: .keys(keys))
    }

    @available(
        *, deprecated,
        message:
            "Identity-token authentication without an audience check is insecure; use authenticator(using:expectedAudience:) or authenticator(using:expectedAudiences:)"
    )
    public static func authenticator(using jwt: JWTService) -> any RequestAuthenticator {
        JWTPayloadAuthenticator<Self>(source: .service(jwt))
    }
}

private enum JWTKeySource: Sendable {
    case keys(JWTKeyCollection)
    case service(JWTService)

    var keyCollection: JWTKeyCollection {
        switch self {
        case .keys(let keys):
            return keys
        case .service(let service):
            return service.keys
        }
    }
}

private struct JWTIdentityTokenAuthenticator<Payload>: BearerAuthenticator
where Payload: JWTIdentityToken & Authenticatable {
    let source: JWTKeySource
    let expectedAudiences: Set<String>
    let trustedAdditionalAudiences: Set<String>

    func authenticate(bearer: BearerAuthorization, for request: Request) async throws {
        let token: Payload = try await self.source.keyCollection.verify(
            bearer.token,
            as: Payload.self,
            expectedAudiences: self.expectedAudiences,
            trustedAdditionalAudiences: self.trustedAdditionalAudiences
        )
        request.auth.login(token)
    }
}

private struct JWTPayloadAuthenticator<Payload>: JWTAuthenticator
where Payload: JWTPayload & Authenticatable {
    let source: JWTKeySource

    var keys: JWTKeyCollection {
        self.source.keyCollection
    }

    func authenticate(jwt: Payload, for request: Request) async throws {
        request.auth.login(jwt)
    }
}

public protocol JWTAuthenticator: BearerAuthenticator {
    associatedtype Payload: JWTPayload
    var keys: JWTKeyCollection { get }
    func authenticate(jwt: Payload, for request: Request) async throws
}

extension JWTAuthenticator {
    public func authenticate(bearer: BearerAuthorization, for request: Request) async throws {
        let payload: Payload = try await self.keys.verify(bearer.token, as: Payload.self)
        if Payload.self is any JWTIdentityToken.Type {
            Logger.current.warning(
                "Identity token verified without an audience check; use expectedAudience or expectedAudiences, or authenticator(keys:expectedAudience:) for authentication"
            )
        }
        try await self.authenticate(jwt: payload, for: request)
    }
}
