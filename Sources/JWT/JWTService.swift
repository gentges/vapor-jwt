import JWTKit
import Logging
import Synchronization
import Vapor

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// Manages JWT signing/verification keys and identity-token providers for a Vapor application.
public final class JWTService: Sendable {
    private let _keys: Mutex<JWTKeyCollection>

    /// The collection of JWT/JWK keys used for signing and verifying tokens.
    public var keys: JWTKeyCollection {
        get { self._keys.withLock { $0 } }
        set { self._keys.withLock { $0 = newValue } }
    }

    /// Sign in with Apple identity-token helper.
    public let apple: Apple

    /// Google identity-token helper.
    public let google: Google

    /// Microsoft identity-token helper.
    public let microsoft: Microsoft

    /// Firebase Auth identity-token helper.
    public let firebaseAuth: FirebaseAuth

    /// Creates a new `JWTService` backed by the given HTTP `client` for remote JWKS fetching.
    public init(keys: JWTKeyCollection = .init(), client: any Client) {
        self._keys = Mutex(keys)
        self.apple = Apple(client: client)
        self.google = Google(client: client)
        self.microsoft = Microsoft(client: client)
        self.firebaseAuth = FirebaseAuth(client: client)
    }

    /// Creates a new `JWTService` using the given application's HTTP client.
    public convenience init(application: Application, keys: JWTKeyCollection = .init()) {
        self.init(keys: keys, client: application.client)
    }

    /// Creates a new `JWTService` for local key signing and verification without a configured HTTP client.
    ///
    /// Pass a `client` (or `application`) when verifying provider identity tokens that fetch remote JWKS.
    public convenience init(keys: JWTKeyCollection = .init()) {
        self.init(keys: keys, client: UnconfiguredJWTClient())
    }

    // MARK: - Generic JWTPayload verification

    @discardableResult
    public func verify<Payload>(
        _ request: Request,
        as _: Payload.Type = Payload.self
    ) async throws -> Payload where Payload: JWTPayload {
        try await self.verify(Self.bearerToken(from: request), as: Payload.self)
    }

    @discardableResult
    public func verify<Payload>(
        _ message: String,
        as _: Payload.Type = Payload.self
    ) async throws -> Payload where Payload: JWTPayload {
        try await self.verify([UInt8](message.utf8), as: Payload.self)
    }

    @discardableResult
    public func verify<Payload>(
        _ message: some DataProtocol & Sendable,
        as _: Payload.Type = Payload.self
    ) async throws -> Payload where Payload: JWTPayload {
        let payload: Payload = try await self.keys.verify(message, as: Payload.self)
        if Payload.self is any JWTIdentityToken.Type {
            Logger.current.warning(
                "Identity token verified without an audience check; use expectedAudience or expectedAudiences, or authenticator(keys:expectedAudience:) for authentication"
            )
        }
        return payload
    }

    // MARK: - Deprecated audience-free JWTIdentityToken verification

    /// The audience-free identity-token call remains available for compatibility.
    @available(*, deprecated, message: "Audience-free identity verification is insecure; use expectedAudience or expectedAudiences")
    @discardableResult
    public func verify<Payload>(
        _ request: Request,
        as _: Payload.Type = Payload.self
    ) async throws -> Payload where Payload: JWTIdentityToken {
        try await self.verifyUncheckedIdentityToken(
            [UInt8](Self.bearerToken(from: request).utf8),
            as: Payload.self
        )
    }

    @available(*, deprecated, message: "Audience-free identity verification is insecure; use expectedAudience or expectedAudiences")
    @discardableResult
    public func verify<Payload>(
        _ message: String,
        as _: Payload.Type = Payload.self
    ) async throws -> Payload where Payload: JWTIdentityToken {
        try await self.verifyUncheckedIdentityToken([UInt8](message.utf8), as: Payload.self)
    }

    @available(*, deprecated, message: "Audience-free identity verification is insecure; use expectedAudience or expectedAudiences")
    @discardableResult
    public func verify<Payload>(
        _ message: some DataProtocol & Sendable,
        as _: Payload.Type = Payload.self
    ) async throws -> Payload where Payload: JWTIdentityToken {
        try await self.verifyUncheckedIdentityToken(message, as: Payload.self)
    }

    // MARK: - Audience-checked JWTIdentityToken verification

    /// Verifies an identity token for one of this application's audiences.
    @discardableResult
    public func verify<Payload>(
        _ request: Request,
        as _: Payload.Type = Payload.self,
        expectedAudience: String,
        trustedAdditionalAudiences: Set<String> = []
    ) async throws -> Payload where Payload: JWTIdentityToken {
        try await self.verify(
            Self.bearerToken(from: request),
            as: Payload.self,
            expectedAudience: expectedAudience,
            trustedAdditionalAudiences: trustedAdditionalAudiences
        )
    }

    @discardableResult
    public func verify<Payload>(
        _ message: String,
        as _: Payload.Type = Payload.self,
        expectedAudience: String,
        trustedAdditionalAudiences: Set<String> = []
    ) async throws -> Payload where Payload: JWTIdentityToken {
        try await self.verify(
            [UInt8](message.utf8),
            as: Payload.self,
            expectedAudience: expectedAudience,
            trustedAdditionalAudiences: trustedAdditionalAudiences
        )
    }

    @discardableResult
    public func verify<Payload>(
        _ message: some DataProtocol & Sendable,
        as _: Payload.Type = Payload.self,
        expectedAudience: String,
        trustedAdditionalAudiences: Set<String> = []
    ) async throws -> Payload where Payload: JWTIdentityToken {
        try await self.keys.verify(
            message,
            as: Payload.self,
            expectedAudience: expectedAudience,
            trustedAdditionalAudiences: trustedAdditionalAudiences
        )
    }

    /// Verifies an identity token for any of the configured audiences.
    @discardableResult
    public func verify<Payload>(
        _ request: Request,
        as _: Payload.Type = Payload.self,
        expectedAudiences: some Sequence<String>,
        trustedAdditionalAudiences: Set<String> = []
    ) async throws -> Payload where Payload: JWTIdentityToken {
        try await self.verify(
            Self.bearerToken(from: request),
            as: Payload.self,
            expectedAudiences: Set(expectedAudiences),
            trustedAdditionalAudiences: trustedAdditionalAudiences
        )
    }

    @discardableResult
    public func verify<Payload>(
        _ message: String,
        as _: Payload.Type = Payload.self,
        expectedAudiences: some Sequence<String>,
        trustedAdditionalAudiences: Set<String> = []
    ) async throws -> Payload where Payload: JWTIdentityToken {
        try await self.verify(
            [UInt8](message.utf8),
            as: Payload.self,
            expectedAudiences: Set(expectedAudiences),
            trustedAdditionalAudiences: trustedAdditionalAudiences
        )
    }

    @discardableResult
    public func verify<Payload>(
        _ message: some DataProtocol & Sendable,
        as _: Payload.Type = Payload.self,
        expectedAudiences: some Sequence<String>,
        trustedAdditionalAudiences: Set<String> = []
    ) async throws -> Payload where Payload: JWTIdentityToken {
        try await self.keys.verify(
            message,
            as: Payload.self,
            expectedAudiences: Set(expectedAudiences),
            trustedAdditionalAudiences: trustedAdditionalAudiences
        )
    }

    // MARK: - Signing

    public func sign<Payload>(
        _ jwt: Payload,
        kid: JWKIdentifier? = nil,
        header: JWTHeader = .init()
    ) async throws -> String where Payload: JWTPayload {
        try await self.keys.sign(jwt, kid: kid, header: header)
    }

    // MARK: - Internal helpers

    internal func verifyUncheckedIdentityToken<Payload: JWTIdentityToken>(
        _ message: some DataProtocol & Sendable,
        as _: Payload.Type
    ) async throws -> Payload {
        let payload = try await verifyIdentityTokenWithoutAudience(
            message,
            as: Payload.self,
            using: self.keys
        )
        Logger.current.warning(
            "Identity token verified without an audience check; use expectedAudience or expectedAudiences, or authenticator(keys:expectedAudience:) for authentication"
        )
        return payload
    }

    internal static func bearerToken(from request: Request) throws -> String {
        guard let token = request.headers.bearerAuthorization?.token else {
            Logger.current.error("Request is missing JWT bearer header")
            throw Abort(.unauthorized)
        }
        return token
    }
}

private struct UnconfiguredJWTClient: Client {
    let contentConfiguration = ContentConfiguration.default()

    func send(_ request: ClientRequest) async throws -> ClientResponse {
        throw JWTError.generic(
            identifier: "Client",
            reason: "No HTTP client configured for JWKS fetching; initialize JWTService with a Client or Application"
        )
    }
}
