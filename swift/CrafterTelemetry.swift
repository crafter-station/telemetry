import Foundation

public enum CrafterPlatform: String, Sendable, Codable {
    case swiftIOS = "swift-ios"
    case swiftMacOS = "swift-macos"
}

public enum CrafterTelemetryHeaders {
    public static let traceparent = "traceparent"
    public static let tracestate = "tracestate"
    public static let app = "x-crafter-app"
    public static let release = "x-crafter-release"
    public static let platform = "x-crafter-platform"
}

public struct CrafterTelemetryConfig: Sendable {
    public let app: String
    public let release: String?
    public let platform: CrafterPlatform
    public let endpoint: URL
    public let token: String?
    public let enabled: Bool
    public let timeoutSeconds: TimeInterval

    public init(
        app: String,
        release: String? = nil,
        platform: CrafterPlatform,
        endpoint: URL,
        token: String? = nil,
        enabled: Bool = true,
        timeoutSeconds: TimeInterval = 2.0
    ) {
        self.app = app
        self.release = release
        self.platform = platform
        self.endpoint = endpoint
        self.token = token
        self.enabled = enabled
        self.timeoutSeconds = timeoutSeconds
    }
}

public struct CrafterTelemetry: Sendable {
    public let config: CrafterTelemetryConfig

    public init(config: CrafterTelemetryConfig) {
        self.config = config
    }

    public var isEnabled: Bool {
        guard config.enabled else { return false }
        if let raw = ProcessInfo.processInfo.environment["CRAFTER_TELEMETRY"]?.lowercased(),
           raw == "0" || raw == "false" {
            return false
        }
        return true
    }

    public static func makeTraceparent(sampled: Bool = true) -> String {
        let traceId = randomNonZeroHex(byteCount: 16)
        let spanId = randomNonZeroHex(byteCount: 8)
        let flags = sampled ? "01" : "00"
        return "00-\(traceId)-\(spanId)-\(flags)"
    }

    public func injectHeaders(into request: inout URLRequest, traceparent: String? = nil) {
        let tp = traceparent ?? Self.makeTraceparent(sampled: true)
        request.setValue(tp, forHTTPHeaderField: CrafterTelemetryHeaders.traceparent)
        request.setValue(config.app, forHTTPHeaderField: CrafterTelemetryHeaders.app)
        request.setValue(config.platform.rawValue, forHTTPHeaderField: CrafterTelemetryHeaders.platform)
        if let release = config.release, !release.isEmpty {
            request.setValue(release, forHTTPHeaderField: CrafterTelemetryHeaders.release)
        }
    }

    public func injected(_ request: URLRequest, traceparent: String? = nil) -> URLRequest {
        var copy = request
        injectHeaders(into: &copy, traceparent: traceparent)
        return copy
    }

    public func sendError(
        _ error: Error,
        event: String = "swift.error",
        route: String? = nil,
        attributes: [String: String] = [:],
        traceparent: String? = nil,
        session: URLSession = .shared
    ) async {
        guard isEnabled else { return }

        let tp = traceparent ?? Self.makeTraceparent(sampled: true)
        let parts = tp.split(separator: "-")
        let traceId = parts.count == 4 ? String(parts[1]) : nil
        let spanId = parts.count == 4 ? String(parts[2]) : nil

        let payload = ErrorBeaconPayload(
            timestamp: ISO8601DateFormatter().string(from: Date()),
            level: "error",
            app: config.app,
            release: config.release,
            platform: config.platform.rawValue,
            event: event,
            route: route,
            traceId: traceId,
            spanId: spanId,
            error: ErrorDetail(
                name: String(describing: type(of: error)),
                message: error.localizedDescription
            ),
            attributes: attributes.isEmpty ? nil : attributes
        )

        await postBeacon(payload, traceparent: tp, session: session)
    }

    public func sendEvent(
        _ event: String,
        attributes: [String: String] = [:],
        traceparent: String? = nil,
        session: URLSession = .shared
    ) async {
        guard isEnabled else { return }

        let tp = traceparent ?? Self.makeTraceparent(sampled: true)
        let parts = tp.split(separator: "-")
        let traceId = parts.count == 4 ? String(parts[1]) : nil
        let spanId = parts.count == 4 ? String(parts[2]) : nil

        let payload = EventBeaconPayload(
            timestamp: ISO8601DateFormatter().string(from: Date()),
            level: "info",
            app: config.app,
            release: config.release,
            platform: config.platform.rawValue,
            event: event,
            traceId: traceId,
            spanId: spanId,
            attributes: attributes.isEmpty ? nil : attributes
        )

        await postBeacon(payload, traceparent: tp, session: session)
    }

    private func postBeacon<T: Encodable>(
        _ payload: T,
        traceparent: String,
        session: URLSession
    ) async {
        do {
            var request = URLRequest(url: config.endpoint)
            request.httpMethod = "POST"
            request.timeoutInterval = config.timeoutSeconds
            request.setValue("application/json", forHTTPHeaderField: "content-type")
            injectHeaders(into: &request, traceparent: traceparent)
            if let token = config.token, !token.isEmpty {
                request.setValue("Bearer \(token)", forHTTPHeaderField: "authorization")
            }
            request.httpBody = try JSONEncoder().encode(payload)
            _ = try await session.data(for: request)
        } catch {
            return
        }
    }

    private static func randomNonZeroHex(byteCount: Int) -> String {
        var rng = SystemRandomNumberGenerator()
        var bytes = [UInt8](repeating: 0, count: byteCount)
        repeat {
            for idx in 0..<byteCount {
                bytes[idx] = UInt8.random(in: 0...255, using: &rng)
            }
        } while bytes.allSatisfy { $0 == 0 }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }
}

private struct ErrorDetail: Encodable {
    let name: String
    let message: String
}

private struct ErrorBeaconPayload: Encodable {
    let timestamp: String
    let level: String
    let app: String
    let release: String?
    let platform: String
    let event: String
    let route: String?
    let traceId: String?
    let spanId: String?
    let error: ErrorDetail
    let attributes: [String: String]?
}

private struct EventBeaconPayload: Encodable {
    let timestamp: String
    let level: String
    let app: String
    let release: String?
    let platform: String
    let event: String
    let traceId: String?
    let spanId: String?
    let attributes: [String: String]?
}
