import type { SecurityFinding, SecurityRule } from '../../types/security.js';
import { classifyEndpointUrl, type EndpointClassification } from '../../utils/network.js';

export const insecureHttpTransportRule: SecurityRule = {
  id: 'SEC-TRN-001',
  name: 'Unencrypted HTTP Transport for Remote Server',
  domain: 'transport',
  description: 'Detects remote HTTP MCP servers communicating over plaintext HTTP instead of HTTPS/TLS.',
  defaultSeverity: 'high',
  evaluate: (context) => {
    if (context.transport.type !== 'http') return [];

    let classification: EndpointClassification;
    try {
      classification = classifyEndpointUrl(context.transport.url);
    } catch {
      return [];
    }

    if (classification.isHttps) return [];

    if (classification.isLocalhost) {
      return [
        {
          id: 'SEC-TRN-001:localhost-http',
          ruleId: 'SEC-TRN-001',
          title: 'Local MCP server uses plaintext HTTP',
          domain: 'transport',
          severity: 'info',
          confidence: 'high',
          classification: 'informational',
          description: `Local endpoint "${context.transport.url}" uses HTTP without TLS. This is typical during local development but must use HTTPS in production deployments.`,
          evidence: [
            {
              source: 'transport',
              location: 'transport.url',
              snippet: context.transport.url,
              detail: 'Protocol is http: on a loopback/localhost address.',
            },
          ],
          remediation: 'Use HTTPS (TLS 1.2+) before exposing this MCP server beyond localhost.',
          target: context.transport.url,
        },
      ];
    }

    return [
      {
        id: 'SEC-TRN-001:remote-http',
        ruleId: 'SEC-TRN-001',
        title: 'Remote MCP server uses unencrypted HTTP',
        domain: 'transport',
        severity: context.policy.requireTlsForRemote ? 'high' : 'medium',
        confidence: 'high',
        classification: 'confirmed_vulnerability',
        description: `Remote endpoint "${context.transport.url}" communicates over plaintext HTTP, exposing MCP tool calls, arguments, auth headers, and responses to interception or tampering.`,
        evidence: [
          {
            source: 'transport',
            location: 'transport.url',
            snippet: context.transport.url,
            detail: `Non-localhost host "${classification.hostname}" configured with http: scheme.`,
          },
        ],
        remediation: 'Terminate TLS (HTTPS) in front of the MCP server and redirect or reject plaintext HTTP connections.',
        target: context.transport.url,
      },
    ];
  },
};

export const missingRemoteAuthRule: SecurityRule = {
  id: 'SEC-TRN-002',
  name: 'Missing Authentication on Remote HTTP Endpoint',
  domain: 'transport',
  description: 'Flags remote HTTP MCP server connections configured without Authorization or API key headers.',
  defaultSeverity: 'high',
  evaluate: (context) => {
    if (context.transport.type !== 'http') return [];

    let classification: EndpointClassification;
    try {
      classification = classifyEndpointUrl(context.transport.url);
    } catch {
      return [];
    }

    if (classification.isLocalhost) return [];

    const headers = context.transport.headers ?? {};
    const headerKeys = Object.keys(headers).map((k) => k.toLowerCase());
    const hasAuthHeader = headerKeys.some(
      (key) =>
        key === 'authorization' ||
        key === 'x-api-key' ||
        key === 'api-key' ||
        key === 'x-auth-token' ||
        key.includes('auth') ||
        key.includes('token'),
    );

    if (hasAuthHeader) return [];

    return [
      {
        id: 'SEC-TRN-002:missing-auth',
        ruleId: 'SEC-TRN-002',
        title: 'Remote HTTP MCP server accessed without authentication headers',
        domain: 'transport',
        severity: context.policy.requireAuthForRemote ? 'high' : 'medium',
        confidence: 'medium',
        classification: 'configuration_warning',
        description: `Remote MCP server "${context.transport.url}" was inspected without an Authorization or API-key header. If the server does not enforce authentication (e.g., OAuth 2.1 / Bearer token), any network caller may invoke its tools.`,
        evidence: [
          {
            source: 'transport',
            location: 'transport.headers',
            snippet: `Configured headers: ${headerKeys.length > 0 ? headerKeys.join(', ') : '(none)'}`,
            detail: 'No standard authentication header was configured for a non-localhost MCP server.',
          },
        ],
        remediation:
          'Implement MCP OAuth 2.1 or strong bearer token authentication for remote MCP servers, and verify unauthenticated requests are rejected with HTTP 401.',
        falsePositiveNotes:
          'Servers protected by mutual TLS (mTLS), VPN/Zero-Trust network policies, or intentionally public read-only servers may not require HTTP Authorization headers.',
        target: context.transport.url,
      },
    ];
  },
};

export const remoteEndpointHygieneRule: SecurityRule = {
  id: 'SEC-TRN-003',
  name: 'Remote Endpoint & Origin Protection Hygiene',
  domain: 'transport',
  description: 'Checks for raw IP endpoints, TLS validation overrides, and reminds about Origin header validation for local HTTP MCP servers.',
  defaultSeverity: 'low',
  evaluate: (context) => {
    const findings: SecurityFinding[] = [];

    if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
      findings.push({
        id: 'SEC-TRN-003:tls-disabled',
        ruleId: 'SEC-TRN-003',
        title: 'TLS certificate verification is globally disabled (NODE_TLS_REJECT_UNAUTHORIZED=0)',
        domain: 'transport',
        severity: 'critical',
        confidence: 'high',
        classification: 'confirmed_vulnerability',
        description:
          'The runtime environment disables Node.js TLS certificate verification, making HTTPS connections vulnerable to man-in-the-middle attacks.',
        evidence: [
          {
            source: 'process.env',
            location: 'NODE_TLS_REJECT_UNAUTHORIZED',
            snippet: 'NODE_TLS_REJECT_UNAUTHORIZED=0',
            detail: 'Node.js global TLS validation bypass detected.',
          },
        ],
        remediation:
          'Unset NODE_TLS_REJECT_UNAUTHORIZED=0 and install proper CA certificates via NODE_EXTRA_CA_CERTS if using private CAs.',
      });
    }

    if (context.transport.type !== 'http') return findings;

    let classification: EndpointClassification;
    try {
      classification = classifyEndpointUrl(context.transport.url);
    } catch {
      return findings;
    }

    if (classification.isIpLiteral && !classification.isLocalhost) {
      findings.push({
        id: 'SEC-TRN-003:ip-literal',
        ruleId: 'SEC-TRN-003',
        title: 'Remote MCP server addressed by raw IP literal',
        domain: 'transport',
        severity: 'low',
        confidence: 'high',
        classification: 'configuration_warning',
        description: `Endpoint "${context.transport.url}" uses a raw IP address ("${classification.hostname}") instead of a DNS hostname, which complicates TLS hostname verification and certificate rotation.`,
        evidence: [
          {
            source: 'transport',
            location: 'transport.url',
            snippet: classification.hostname,
            detail: 'Hostname is an IP literal.',
          },
        ],
        remediation: 'Use a stable DNS hostname with a valid TLS certificate matching the domain.',
        target: context.transport.url,
      });
    }

    if (classification.isLocalhost) {
      findings.push({
        id: 'SEC-TRN-003:dns-rebinding-advisory',
        ruleId: 'SEC-TRN-003',
        title: 'Verify Origin and Host header validation on local Streamable HTTP server',
        domain: 'transport',
        severity: 'info',
        confidence: 'low',
        classification: 'informational',
        description:
          'Local Streamable HTTP MCP servers can be targeted by browser-based DNS rebinding or cross-origin requests if Origin and Host headers are not validated per the MCP Streamable HTTP security guidelines.',
        evidence: [
          {
            source: 'transport',
            location: 'transport.url',
            snippet: context.transport.url,
            detail: 'Localhost Streamable HTTP transport in use.',
          },
        ],
        remediation:
          'Ensure the MCP server binds strictly to 127.0.0.1/::1 and validates incoming Origin and Host headers against an explicit allowlist.',
        target: context.transport.url,
      });
    }

    return findings;
  },
};

export const weakAuthHeaderSchemeRule: SecurityRule = {
  id: 'SEC-TRN-004',
  name: 'Weak HTTP Authentication Scheme',
  domain: 'transport',
  description: 'Detects HTTP Basic Auth over plaintext HTTP or unusually short static auth tokens.',
  defaultSeverity: 'high',
  evaluate: (context) => {
    if (context.transport.type !== 'http' || !context.transport.headers) return [];

    const findings: SecurityFinding[] = [];
    let isHttps = false;
    try {
      isHttps = classifyEndpointUrl(context.transport.url).isHttps;
    } catch {
      return [];
    }

    for (const [key, value] of Object.entries(context.transport.headers)) {
      const lowerKey = key.toLowerCase();
      if (lowerKey === 'authorization' && /^basic\s+/i.test(value.trim())) {
        findings.push({
          id: 'SEC-TRN-004:basic-auth',
          ruleId: 'SEC-TRN-004',
          title: isHttps
            ? 'HTTP Basic Authentication used for MCP server'
            : 'HTTP Basic Authentication transmitted over unencrypted HTTP',
          domain: 'transport',
          severity: isHttps ? 'medium' : 'critical',
          confidence: 'high',
          classification: isHttps ? 'configuration_warning' : 'confirmed_vulnerability',
          description: isHttps
            ? 'HTTP Basic Authentication sends static base64-encoded credentials on every request instead of short-lived OAuth 2.1 tokens.'
            : 'HTTP Basic Authentication transmits base64-encoded credentials in plaintext over HTTP.',
          evidence: [
            {
              source: 'transport',
              location: `transport.headers.${key}`,
              snippet: 'Authorization: Basic [REDACTED]',
              detail: `Basic auth scheme used with ${isHttps ? 'https' : 'http'} endpoint.`,
            },
          ],
          remediation: 'Use HTTPS and migrate to MCP OAuth 2.1 or short-lived scoped Bearer tokens.',
          target: context.transport.url,
        });
      }
    }

    return findings;
  },
};

export const protocolCompatibilitySecurityRule: SecurityRule = {
  id: 'SEC-TRN-005',
  name: 'Unsupported MCP Protocol Version',
  domain: 'transport',
  description: 'Flags servers negotiating an unrecognized or unsupported MCP protocol revision.',
  defaultSeverity: 'medium',
  evaluate: (context) => {
    const protocol = context.discovery?.protocol ?? context.diagnostics?.protocol;
    if (!protocol || protocol.isSupportedVersion) return [];

    return [
      {
        id: `SEC-TRN-005:${protocol.negotiatedVersion}`,
        ruleId: 'SEC-TRN-005',
        title: `Server negotiated unsupported MCP protocol version "${protocol.negotiatedVersion}"`,
        domain: 'transport',
        severity: 'medium',
        confidence: 'high',
        classification: 'configuration_warning',
        description: `Negotiated protocol version "${protocol.negotiatedVersion}" is not among supported versions (${protocol.supportedVersions.join(', ')}). Older or non-standard protocol revisions may lack modern authorization and security primitives.`,
        evidence: [
          {
            source: 'initialize',
            location: 'protocol.negotiatedVersion',
            snippet: protocol.negotiatedVersion,
            detail: `Supported versions: ${protocol.supportedVersions.join(', ')}`,
          },
        ],
        remediation: 'Upgrade the MCP server to an officially supported MCP protocol revision.',
      },
    ];
  },
};

export const TRANSPORT_SECURITY_RULES: readonly SecurityRule[] = [
  insecureHttpTransportRule,
  missingRemoteAuthRule,
  remoteEndpointHygieneRule,
  weakAuthHeaderSchemeRule,
  protocolCompatibilitySecurityRule,
];
