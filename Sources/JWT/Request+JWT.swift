import JWTKit
import Vapor

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

extension Request {
    /// Returns a request-scoped JWT helper backed by the given `JWTService`.
    public func jwt(using service: JWTService) -> JWT {
        .init(_request: self, _service: service)
    }

    /// Returns a request-scoped JWT helper backed by the given `JWTKeyCollection`.
    public func jwt(using keys: JWTKeyCollection) -> JWT {
        .init(_request: self, _service: JWTService(keys: keys))
    }

    public struct JWT: Sendable {
        public let _request: Request
        public let _service: JWTService

        @discardableResult
        public func verify<Payload>(as _: Payload.Type = Payload.self) async throws -> Payload
        where Payload: JWTPayload {
            try await self._service.verify(self._request, as: Payload.self)
        }

        @discardableResult
        public func verify<Payload>(_ message: String, as _: Payload.Type = Payload.self) async throws -> Payload
        where Payload: JWTPayload {
            try await self._service.verify(message, as: Payload.self)
        }

        @discardableResult
        public func verify<Payload>(_ message: some DataProtocol & Sendable, as _: Payload.Type = Payload.self) async throws -> Payload
        where Payload: JWTPayload {
            try await self._service.verify(message, as: Payload.self)
        }

        /// The audience-free identity-token call remains available for compatibility.
        @available(*, deprecated, message: "Audience-free identity verification is insecure; use expectedAudience or expectedAudiences")
        @discardableResult
        public func verify<Payload>(as _: Payload.Type = Payload.self) async throws -> Payload
        where Payload: JWTIdentityToken {
            try await self._service.verifyUncheckedIdentityToken(
                [UInt8](JWTService.bearerToken(from: self._request).utf8),
                as: Payload.self
            )
        }

        @available(*, deprecated, message: "Audience-free identity verification is insecure; use expectedAudience or expectedAudiences")
        @discardableResult
        public func verify<Payload>(_ message: String, as _: Payload.Type = Payload.self) async throws -> Payload
        where Payload: JWTIdentityToken {
            try await self._service.verifyUncheckedIdentityToken([UInt8](message.utf8), as: Payload.self)
        }

        @available(*, deprecated, message: "Audience-free identity verification is insecure; use expectedAudience or expectedAudiences")
        @discardableResult
        public func verify<Payload>(_ message: some DataProtocol & Sendable, as _: Payload.Type = Payload.self) async throws -> Payload
        where Payload: JWTIdentityToken {
            try await self._service.verifyUncheckedIdentityToken(message, as: Payload.self)
        }

        /// Verifies an identity token for one of this application's audiences.
        @discardableResult
        public func verify<Payload>(
            as _: Payload.Type = Payload.self,
            expectedAudience: String,
            trustedAdditionalAudiences: Set<String> = []
        ) async throws -> Payload where Payload: JWTIdentityToken {
            try await self._service.verify(
                self._request,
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
            try await self._service.verify(
                message,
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
            try await self._service.verify(
                message,
                as: Payload.self,
                expectedAudience: expectedAudience,
                trustedAdditionalAudiences: trustedAdditionalAudiences
            )
        }

        /// Verifies an identity token for any of the configured audiences.
        @discardableResult
        public func verify<Payload>(
            as _: Payload.Type = Payload.self,
            expectedAudiences: some Sequence<String>,
            trustedAdditionalAudiences: Set<String> = []
        ) async throws -> Payload where Payload: JWTIdentityToken {
            try await self._service.verify(
                self._request,
                as: Payload.self,
                expectedAudiences: expectedAudiences,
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
            try await self._service.verify(
                message,
                as: Payload.self,
                expectedAudiences: expectedAudiences,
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
            try await self._service.verify(
                message,
                as: Payload.self,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences
            )
        }

        public func sign<Payload>(
            _ jwt: Payload,
            kid: JWKIdentifier? = nil,
            header: JWTHeader = .init()
        ) async throws -> String where Payload: JWTPayload {
            try await self._service.sign(jwt, kid: kid, header: header)
        }
    }
}
