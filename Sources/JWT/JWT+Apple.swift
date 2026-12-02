import JWTKit
import Logging
import Synchronization
import Vapor

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

extension Request.JWT {
    public var apple: Apple {
        .init(_jwt: self)
    }

    public struct Apple: Sendable {
        public let _jwt: Request.JWT

        public func verify(
            applicationIdentifier: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = []
        ) async throws -> AppleIdentityToken {
            try await self._jwt._service.apple.verify(
                self._jwt._request,
                applicationIdentifier: applicationIdentifier,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences
            )
        }

        public func verify(
            _ message: String,
            applicationIdentifier: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = []
        ) async throws -> AppleIdentityToken {
            try await self._jwt._service.apple.verify(
                message,
                applicationIdentifier: applicationIdentifier,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences
            )
        }

        public func verify(
            _ message: some DataProtocol & Sendable,
            applicationIdentifier: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = []
        ) async throws -> AppleIdentityToken {
            try await self._jwt._service.apple.verify(
                message,
                applicationIdentifier: applicationIdentifier,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences
            )
        }
    }
}

extension JWTService {
    public final class Apple: Sendable {
        private struct State: Sendable {
            var jwks: EndpointCache<JWKS>
            var jwksEndpoint: URI
            var applicationIdentifier: String?
        }

        private let client: any Client
        private let state: Mutex<State>

        public init(
            client: any Client,
            jwksEndpoint: URI = "https://appleid.apple.com/auth/keys",
            applicationIdentifier: String? = nil
        ) {
            self.client = client
            self.state = Mutex(
                State(
                    jwks: EndpointCache(uri: jwksEndpoint, client: client),
                    jwksEndpoint: jwksEndpoint,
                    applicationIdentifier: applicationIdentifier
                )
            )
        }

        public func keys(using client: (any Client)? = nil) async throws -> JWTKeyCollection {
            let jwks = try await self.jwks.get(using: client ?? self.client)
            return try await JWTKeyCollection().add(jwks: jwks)
        }

        public var jwks: EndpointCache<JWKS> {
            self.state.withLock { $0.jwks }
        }

        public var jwksEndpoint: URI {
            get {
                self.state.withLock { $0.jwksEndpoint }
            }
            set {
                self.state.withLock { state in
                    state.jwksEndpoint = newValue
                    state.jwks = EndpointCache(uri: newValue, client: self.client)
                }
            }
        }

        public var applicationIdentifier: String? {
            get {
                self.state.withLock { $0.applicationIdentifier }
            }
            set {
                self.state.withLock { $0.applicationIdentifier = newValue }
            }
        }

        public func verify(
            _ request: Request,
            applicationIdentifier: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = [],
            using client: (any Client)? = nil
        ) async throws -> AppleIdentityToken {
            guard let token = request.headers.bearerAuthorization?.token else {
                Logger.current.error("Request is missing JWT bearer header.")
                throw Abort(.unauthorized)
            }
            return try await self.verify(
                token,
                applicationIdentifier: applicationIdentifier,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences,
                using: client
            )
        }

        public func verify(
            _ message: String,
            applicationIdentifier: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = [],
            using client: (any Client)? = nil
        ) async throws -> AppleIdentityToken {
            try await self.verify(
                [UInt8](message.utf8),
                applicationIdentifier: applicationIdentifier,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences,
                using: client
            )
        }

        public func verify(
            _ message: some DataProtocol & Sendable,
            applicationIdentifier: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = [],
            using client: (any Client)? = nil
        ) async throws -> AppleIdentityToken {
            guard applicationIdentifier == nil || expectedAudiences == nil else {
                throw JWTError.generic(
                    identifier: "Audience",
                    reason: "Pass either applicationIdentifier or expectedAudiences, not both"
                )
            }
            let keys = try await self.keys(using: client)
            let configuredID = applicationIdentifier ?? self.applicationIdentifier
            if let expectedAudiences = expectedAudiences ?? configuredID.map({ [$0] }) {
                return try await keys.verify(
                    message,
                    as: AppleIdentityToken.self,
                    expectedAudiences: expectedAudiences,
                    trustedAdditionalAudiences: trustedAdditionalAudiences
                )
            }

            guard trustedAdditionalAudiences.isEmpty else {
                throw JWTError.generic(
                    identifier: "Audience",
                    reason: "Expected audience required when trusting additional audiences"
                )
            }
            let token = try await verifyIdentityTokenWithoutAudience(message, as: AppleIdentityToken.self, using: keys)
            Logger.current.warning(
                "Apple identity token verified without an audience check; set jwt.apple.applicationIdentifier or pass expectedAudiences"
            )
            return token
        }
    }
}
