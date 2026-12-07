import type { ExtractedUrlFinding, SuspiciousStringFinding } from '../types';
import type {
  AnalysisFinding,
  AnalyzedUrlEntry,
  EpistemicStatus,
  EvidenceSeverity,
  UrlDomainAnalysisResult,
} from '../analysisTypes';

const IPV4_REGEX = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const SUSPICIOUS_PORT_REGEX = /^(4444|1337|31337|8080|8443|9001)$/;
const PAYLOAD_EXT_REGEX = /\.(apk|dex|jar|so|bin|sh|elf)(\?.*)?$/i;

// Optional local reputation indicators (explicitly sourced as external threat intelligence if matched).
// Kept empty/minimal unless populated by verified threat feeds; never fabricates hits.
const KNOWN_THREAT_INDICATORS: Record<string, string> = {};

export function analyzeUrlsAndDomains(
  rawUrls: ExtractedUrlFinding[],
  suspiciousStrings: SuspiciousStringFinding[],
): {
  result: UrlDomainAnalysisResult;
  findings: AnalysisFinding[];
} {
  const deduped = new Map<string, AnalyzedUrlEntry>();

  for (const item of rawUrls) {
    let parsed: URL;
    try {
      parsed = new URL(item.url.trim());
    } catch {
      continue;
    }

    const normalizedUrl = parsed.toString();
    const key = `${normalizedUrl}|${item.source}`;
    if (deduped.has(key)) continue;

    const scheme = parsed.protocol.replace(':', '').toLowerCase();
    const hostname = parsed.hostname.toLowerCase();
    const port = parsed.port || null;

    const isCleartextHttp = scheme === 'http';
    const isIpLiteral = IPV4_REGEX.test(hostname);
    const heuristicFlags: string[] = [];

    if (isCleartextHttp) {
      heuristicFlags.push('cleartext_http_transport');
    }
    if (isIpLiteral) {
      heuristicFlags.push('ip_literal_endpoint');
    }
    if (hostname.endsWith('.onion')) {
      heuristicFlags.push('tor_hidden_service_domain');
    }
    if (port && SUSPICIOUS_PORT_REGEX.test(port)) {
      heuristicFlags.push(`non_standard_port_${port}`);
    }
    if (PAYLOAD_EXT_REGEX.test(parsed.pathname)) {
      heuristicFlags.push('executable_or_binary_payload_path');
    }

    const threatMatch = KNOWN_THREAT_INDICATORS[hostname] ?? null;

    let severity: EvidenceSeverity = 'info';
    let epistemicStatus: EpistemicStatus = 'static_indicator';

    if (threatMatch) {
      severity = 'high';
      epistemicStatus = 'external_threat_intelligence';
    } else if (
      (isIpLiteral && PAYLOAD_EXT_REGEX.test(parsed.pathname)) ||
      hostname.endsWith('.onion')
    ) {
      severity = 'high';
      epistemicStatus = 'heuristic_suspicion';
    } else if (isIpLiteral || PAYLOAD_EXT_REGEX.test(parsed.pathname)) {
      severity = 'medium';
      epistemicStatus = 'heuristic_suspicion';
    } else if (isCleartextHttp) {
      severity = 'low';
      epistemicStatus = 'static_indicator';
    }

    deduped.set(key, {
      url: normalizedUrl,
      scheme,
      domain: hostname,
      port,
      source: item.source,
      is_cleartext_http: isCleartextHttp,
      is_ip_literal: isIpLiteral,
      heuristic_flags: heuristicFlags,
      threat_intel_match: threatMatch,
      severity,
      epistemic_status: epistemicStatus,
    });
  }

  const entries = Array.from(deduped.values());
  const cleartextEntries = entries.filter((e) => e.is_cleartext_http);
  const ipEntries = entries.filter((e) => e.is_ip_literal);
  const heuristicFlagged = entries.filter((e) => e.heuristic_flags.length > 0);
  const intelMatches = entries.filter((e) => e.threat_intel_match !== null);

  const findings: AnalysisFinding[] = [];

  if (ipEntries.length > 0) {
    const hasHighPayload = ipEntries.some((e) =>
      e.heuristic_flags.includes('executable_or_binary_payload_path'),
    );
    findings.push({
      finding_id: 'url-ip-literal-endpoints',
      category: 'url_domain',
      title: `${ipEntries.length} Hardcoded IP-Address URL Endpoint(s) Found`,
      description: `DEX bytecode contains ${ipEntries.length} URL(s) targeting raw IP addresses rather than standard domain names. This is a heuristic indicator requiring endpoint review, not proof of malicious C2.`,
      severity: hasHighPayload ? 'high' : 'medium',
      confidence: 0.78,
      evidence: ipEntries.slice(0, 15).map((e) => `${e.url} [${e.source}]`),
      evidence_sources: Array.from(new Set(ipEntries.map((e) => e.source))),
      detection_method: 'static_dex_reference',
      epistemic_status: 'heuristic_suspicion',
      limitations:
        'Some legitimate developer test endpoints, local router SDKs, or CDN health checks also reference IP literals; static inspection does not prove runtime network connections.',
    });
  }

  if (cleartextEntries.length > 0) {
    findings.push({
      finding_id: 'url-cleartext-http',
      category: 'url_domain',
      title: `${cleartextEntries.length} Cleartext HTTP URL(s) Detected in DEX Strings`,
      description: `Identified ${cleartextEntries.length} unencrypted http:// URL string(s) across DEX files. Note that many third-party SDKs embed fallback or XML namespace/example HTTP strings that may never execute.`,
      severity: 'low',
      confidence: 0.8,
      evidence: cleartextEntries.slice(0, 15).map((e) => `${e.url} [${e.source}]`),
      evidence_sources: Array.from(new Set(cleartextEntries.map((e) => e.source))),
      detection_method: 'static_dex_reference',
      epistemic_status: 'static_indicator',
      limitations:
        'Presence of an http:// string in DEX does not confirm cleartext traffic occurs at runtime or bypasses Android Network Security Config.',
    });
  }

  const onionFindings = suspiciousStrings.filter((s) => /\.onion\b/i.test(s.value));
  if (onionFindings.length > 0 && !entries.some((e) => e.domain.endsWith('.onion'))) {
    findings.push({
      finding_id: 'url-onion-strings',
      category: 'url_domain',
      title: 'Tor (.onion) String Indicator Found in DEX',
      description: 'Detected .onion hidden service string reference in DEX bytecode.',
      severity: 'high',
      confidence: 0.82,
      evidence: onionFindings.map((s) => `${s.value} [${s.source}]`),
      evidence_sources: Array.from(new Set(onionFindings.map((s) => s.source))),
      detection_method: 'static_dex_reference',
      epistemic_status: 'heuristic_suspicion',
      limitations: 'Static string match only; runtime Tor routing is not verified.',
    });
  }

  return {
    result: {
      total_urls: entries.length,
      cleartext_http_count: cleartextEntries.length,
      ip_literal_count: ipEntries.length,
      flagged_count: heuristicFlagged.length,
      threat_intel_matches: intelMatches.length,
      urls: entries,
      assessment_note:
        'URL findings from DEX strings are static heuristic indicators. No domain is labeled malicious without supporting threat intelligence or observed runtime evidence.',
    },
    findings,
  };
}
