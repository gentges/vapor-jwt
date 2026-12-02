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
    public var google: Google {
        .init(_jwt: self)
    }

    public struct Google: Sendable {
        public let _jwt: Request.JWT

        public func verify(
            applicationIdentifier: String? = nil,
            gSuiteDomainName: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = [],
            trustedAuthorizedPresenters: Set<String>? = nil
        ) async throws -> GoogleIdentityToken {
            try await self._jwt._service.google.verify(
                self._jwt._request,
                applicationIdentifier: applicationIdentifier,
                gSuiteDomainName: gSuiteDomainName,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences,
                trustedAuthorizedPresenters: trustedAuthorizedPresenters
            )
        }

        public func verify(
            _ message: String,
            applicationIdentifier: String? = nil,
            gSuiteDomainName: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = [],
            trustedAuthorizedPresenters: Set<String>? = nil
        ) async throws -> GoogleIdentityToken {
            try await self._jwt._service.google.verify(
                message,
                applicationIdentifier: applicationIdentifier,
                gSuiteDomainName: gSuiteDomainName,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences,
                trustedAuthorizedPresenters: trustedAuthorizedPresenters
            )
        }

        public func verify(
            _ message: some DataProtocol & Sendable,
            applicationIdentifier: String? = nil,
            gSuiteDomainName: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = [],
            trustedAuthorizedPresenters: Set<String>? = nil
        ) async throws -> GoogleIdentityToken {
            try await self._jwt._service.google.verify(
                message,
                applicationIdentifier: applicationIdentifier,
                gSuiteDomainName: gSuiteDomainName,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences,
                trustedAuthorizedPresenters: trustedAuthorizedPresenters
            )
        }
    }
}

extension JWTService {
    public final class Google: Sendable {
        private struct State: Sendable {
            var jwks: EndpointCache<JWKS>
            var jwksEndpoint: URI
            var applicationIdentifier: String?
            var gSuiteDomainName: String?
        }

        private let client: any Client
        private let state: Mutex<State>

        public init(
            client: any Client,
            jwksEndpoint: URI = "https://www.googleapis.com/oauth2/v3/certs",
            applicationIdentifier: String? = nil,
            gSuiteDomainName: String? = nil
        ) {
            self.client = client
            self.state = Mutex(
                State(
                    jwks: EndpointCache(uri: jwksEndpoint, client: client),
                    jwksEndpoint: jwksEndpoint,
                    applicationIdentifier: applicationIdentifier,
                    gSuiteDomainName: gSuiteDomainName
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

        public var gSuiteDomainName: String? {
            get {
                self.state.withLock { $0.gSuiteDomainName }
            }
            set {
                self.state.withLock { $0.gSuiteDomainName = newValue }
            }
        }

        public func verify(
            _ request: Request,
            applicationIdentifier: String? = nil,
            gSuiteDomainName: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = [],
            trustedAuthorizedPresenters: Set<String>? = nil,
            using client: (any Client)? = nil
        ) async throws -> GoogleIdentityToken {
            guard let token = request.headers.bearerAuthorization?.token else {
                Logger.current.error("Request is missing JWT bearer header.")
                throw Abort(.unauthorized)
            }
            return try await self.verify(
                token,
                applicationIdentifier: applicationIdentifier,
                gSuiteDomainName: gSuiteDomainName,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences,
                trustedAuthorizedPresenters: trustedAuthorizedPresenters,
                using: client
            )
        }

        public func verify(
            _ message: String,
            applicationIdentifier: String? = nil,
            gSuiteDomainName: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = [],
            trustedAuthorizedPresenters: Set<String>? = nil,
            using client: (any Client)? = nil
        ) async throws -> GoogleIdentityToken {
            try await self.verify(
                [UInt8](message.utf8),
                applicationIdentifier: applicationIdentifier,
                gSuiteDomainName: gSuiteDomainName,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences,
                trustedAuthorizedPresenters: trustedAuthorizedPresenters,
                using: client
            )
        }

        public func verify(
            _ message: some DataProtocol & Sendable,
            applicationIdentifier: String? = nil,
            gSuiteDomainName: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = [],
            trustedAuthorizedPresenters: Set<String>? = nil,
            using client: (any Client)? = nil
        ) async throws -> GoogleIdentityToken {
            guard applicationIdentifier == nil || expectedAudiences == nil else {
                throw JWTError.generic(
                    identifier: "Audience",
                    reason: "Pass either applicationIdentifier or expectedAudiences, not both"
                )
            }
            let keys = try await self.keys(using: client)
            let configuredID = applicationIdentifier ?? self.applicationIdentifier
            let token: GoogleIdentityToken
            if let expectedAudiences = expectedAudiences ?? configuredID.map({ [$0] }) {
                if let trustedAuthorizedPresenters {
                    token = try await keys.verify(
                        message,
                        as: GoogleIdentityToken.self,
                        expectedAudiences: expectedAudiences,
                        trustedAdditionalAudiences: trustedAdditionalAudiences,
                        trustedAuthorizedPresenters: trustedAuthorizedPresenters
                    )
                } else {
                    token = try await keys.verify(
                        message,
                        as: GoogleIdentityToken.self,
                        expectedAudiences: expectedAudiences,
                        trustedAdditionalAudiences: trustedAdditionalAudiences
                    )
                }
            } else {
                guard trustedAdditionalAudiences.isEmpty, trustedAuthorizedPresenters == nil else {
                    throw JWTError.generic(
                        identifier: "Audience",
                        reason: "Expected audience required for audience or authorized presenter options"
                    )
                }
                token = try await verifyIdentityTokenWithoutAudience(message, as: GoogleIdentityToken.self, using: keys)
                Logger.current.warning(
                    "Google identity token verified without an audience check; set jwt.google.applicationIdentifier or pass expectedAudiences"
                )
            }

            if let gSuiteDomainName = gSuiteDomainName ?? self.gSuiteDomainName {
                guard let hd = token.hostedDomain, hd.value == gSuiteDomainName else {
                    throw JWTError.claimVerificationFailure(
                        failedClaim: token.hostedDomain,
                        reason: "Hosted domain claim does not match gSuite domain name"
                    )
                }
            }
            return token
        }
    }
}
