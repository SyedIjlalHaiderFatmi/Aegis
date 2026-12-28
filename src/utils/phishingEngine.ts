import type { PhishingFeatureVector, ScanRecord } from '../types/aegis.ts';
import { classifySeverity } from './riskEngine.ts';
import { clampScore, defangUrl, makeSafeId, sanitizeList, truncate } from './validation.ts';

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc',
]);

const HIGH_RISK_TLDS = new Set([
  'zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'click', 'loan', 'work', 'support', 'rest', 'cam', 'monster', 'icu', 'buzz',
]);

const ELEVATED_TLDS = new Set([
  'info', 'online', 'site', 'shop', 'club', 'link', 'live', 'cc', 'pw', 'su', 'me', 'biz', 'tech', 'space',
]);

const BRAND_TARGETS = [
  'paypal', 'microsoft', 'google', 'apple', 'amazon', 'chase', 'netflix', 'github', 'docusign', 'binance', 'coinbase', 'linkedin', 'dropbox', 'bankofamerica',
];

const SUSPICIOUS_KEYWORDS = [
  'login', 'signin', 'verify', 'verification', 'account', 'secure', 'security', 'update', 'suspended', 'locked',
  'confirm', 'password', 'credential', 'wallet', 'invoice', 'payment', 'billing', 'urgent', 'unlock', 'webscr', 'auth', 'sso', 'mfa', 'otp',
];

const URGENCY_PHRASES = [
  'immediately', 'urgent', 'within 24 hours', 'within 12 hours', 'final notice', 'suspended', 'permanently closed',
  'unauthorized login', 'verify immediately', 'action required', 'wire transfer', 'gift card', 'legal action', 'account will be terminated',
];

const CREDENTIAL_CUES = [
  'enter your password', 'confirm your identity', 'reset your password', 'one-time passcode', 'verification code',
  'card number', 'cvv', 'social security', 'bank details', 'seed phrase', 'private key', 'click the link below', 'sign in below',
];

const RISKY_ATTACHMENTS = ['.exe', '.scr', '.bat', '.cmd', '.js', '.vbs', '.ps1', '.hta', '.iso', '.img', '.jar', '.html', '.htm', '.zip', '.rar'];

export function shannonEntropy(text: string): number {
  if (!text) return 0;
  const freq = new Map<string, number>();
  for (const ch of text) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let ent = 0;
  const len = text.length;
  for (const count of freq.values()) {
    const p = count / len;
    ent -= p * Math.log2(p);
  }
  return Math.round(ent * 100) / 100;
}

export function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) dp[i][0] = i;
  for (let j = 0; j <= n; j += 1) dp[0][j] = j;
  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function normalizeHomoglyphs(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/@/g, 'a');
}

function isIpv4OrNumericHost(hostname: string): boolean {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) return true;
  if (/^0x[0-9a-f]+$/i.test(hostname)) return true;
  if (/^\d{7,}$/.test(hostname)) return true;
  if (hostname.startsWith('[') && hostname.endsWith(']')) return true;
  return false;
}

function detectBrandImpersonation(hostname: string): { brand?: string; distance?: number; exactSpoof: boolean } {
  const lower = hostname.toLowerCase();
  const labels = lower.split('.').filter(Boolean);
  const registrable = labels.length >= 2 ? labels[labels.length - 2] : labels[0] ?? '';
  const normalizedReg = normalizeHomoglyphs(registrable);
  const fullNormalized = normalizeHomoglyphs(lower);

  for (const brand of BRAND_TARGETS) {
    const isOfficial = lower === `${brand}.com` || lower.endsWith(`.${brand}.com`) || lower === `${brand}.org` || lower.endsWith(`.${brand}.org`);
    if (isOfficial) return { exactSpoof: false };

    // Subdomain/path abuse like paypal.verify-login.xyz or paypal-secure.info
    if (fullNormalized.includes(brand) && !isOfficial) {
      return { brand, distance: 0, exactSpoof: true };
    }

    const dist = levenshtein(normalizedReg, brand);
    if (brand.length >= 5 && dist > 0 && dist <= 2) {
      return { brand, distance: dist, exactSpoof: false };
    }
  }
  return { exactSpoof: false };
}

export function extractUrls(text: string): string[] {
  const matches = text.match(/https?:\/\/[^\s<>"')]+/gi) ?? [];
  return Array.from(new Set(matches)).slice(0, 12);
}

export interface PhishingInput {
  url?: string;
  emailText?: string;
  senderHeader?: string;
  replyToHeader?: string;
  attachmentNames?: string;
  ownerId: string;
}

function analyzeSingleUrl(rawUrl: string): { score: number; features: PhishingFeatureVector; indicators: string[] } {
  const trimmed = rawUrl.trim();
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    return {
      score: 65,
      indicators: ['Malformed URL syntax prevented standard parsing (common obfuscation pattern).'],
      features: {
        urlLength: trimmed.length,
        domainLength: trimmed.length,
        subdomainCount: 0,
        pathDepth: 0,
        dotCount: (trimmed.match(/\./g) ?? []).length,
        hyphenCount: (trimmed.match(/-/g) ?? []).length,
        digitRatio: 0,
        hasIpHost: false,
        hasAtSymbol: trimmed.includes('@'),
        hasPunycode: trimmed.toLowerCase().includes('xn--'),
        hasHttps: /^https:\/\//i.test(trimmed),
        isShortener: false,
        hasDoubleSlashRedirect: false,
        domainEntropy: shannonEntropy(trimmed),
        pathEntropy: 0,
        tldRisk: 'high',
        suspiciousKeywords: [],
        urgencyScore: 0,
        credentialCueScore: 0,
        extractedUrlsCount: 1,
        riskyAttachments: [],
        replyToMismatch: false,
      },
    };
  }

  const host = parsed.hostname.toLowerCase();
  const labels = host.split('.').filter(Boolean);
  const tld = labels.length > 0 ? labels[labels.length - 1] : '';
  const subdomainCount = Math.max(0, labels.length - 2);
  const pathStr = parsed.pathname + parsed.search;
  const pathDepth = parsed.pathname.split('/').filter(Boolean).length;
  const dotCount = (trimmed.match(/\./g) ?? []).length;
  const hyphenCount = (host.match(/-/g) ?? []).length;
  const digits = (trimmed.match(/\d/g) ?? []).length;
  const digitRatio = trimmed.length > 0 ? Math.round((digits / trimmed.length) * 100) / 100 : 0;

  const hasIpHost = isIpv4OrNumericHost(host);
  const hasAtSymbol = trimmed.includes('@');
  const hasPunycode = host.includes('xn--');
  const hasHttps = parsed.protocol === 'https:';
  const isShortener = SHORTENERS.has(host);
  const hasDoubleSlashRedirect = parsed.pathname.includes('//') || parsed.search.includes('//http');
  const domainEntropy = shannonEntropy(host);
  const pathEntropy = shannonEntropy(pathStr);

  const tldRisk: 'low' | 'elevated' | 'high' = HIGH_RISK_TLDS.has(tld)
    ? 'high'
    : ELEVATED_TLDS.has(tld)
      ? 'elevated'
      : 'low';

  const brandCheck = detectBrandImpersonation(host);
  const lowerAll = (host + pathStr).toLowerCase();
  const suspiciousKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => lowerAll.includes(kw));

  let score = 0;
  const indicators: string[] = [];

  if (hasIpHost) {
    score += 34;
    indicators.push(`Host uses a raw IP or numeric address (${host}) instead of a registered domain.`);
  }
  if (hasAtSymbol) {
    score += 28;
    indicators.push('URL contains "@" symbol, which can mask the true destination host.');
  }
  if (hasPunycode) {
    score += 26;
    indicators.push('Domain uses punycode ("xn--") encoding, a common internationalized homograph vector.');
  }
  if (brandCheck.brand) {
    score += brandCheck.exactSpoof ? 32 : 25;
    indicators.push(
      brandCheck.exactSpoof
        ? `Domain embeds brand name "${brandCheck.brand}" outside its official domain.`
        : `Domain closely resembles "${brandCheck.brand}" (edit distance ${brandCheck.distance}, possible typosquat).`,
    );
  }
  if (tldRisk === 'high') {
    score += 18;
    indicators.push(`Top-level domain ".${tld}" is frequently associated with disposable phishing infrastructure.`);
  } else if (tldRisk === 'elevated') {
    score += 9;
    indicators.push(`Top-level domain ".${tld}" carries elevated phishing abuse rates.`);
  }
  if (!hasHttps) {
    score += 12;
    indicators.push('Unencrypted HTTP scheme (missing TLS transport protection).');
  }
  if (isShortener) {
    score += 14;
    indicators.push(`URL uses a link shortener (${host}) that conceals the final destination.`);
  }
  if (hasDoubleSlashRedirect) {
    score += 14;
    indicators.push('Path/query contains nested "//" redirect syntax.');
  }
  if (subdomainCount >= 3) {
    score += 15;
    indicators.push(`Excessive subdomain depth (${subdomainCount} subdomains) often used to obscure registrable domain.`);
  } else if (subdomainCount === 2) {
    score += 5;
  }
  if (hyphenCount >= 2) {
    score += 9;
    indicators.push(`Multiple hyphens in hostname (${hyphenCount}) suggest synthetic campaign naming.`);
  }
  if (trimmed.length >= 110) {
    score += 12;
    indicators.push(`Unusually long URL (${trimmed.length} chars) may hide malicious redirect parameters.`);
  } else if (trimmed.length >= 75) {
    score += 6;
  }
  if (domainEntropy >= 3.8) {
    score += 12;
    indicators.push(`High hostname randomness (Shannon entropy ${domainEntropy} bits/char).`);
  }
  if (pathEntropy >= 4.4 && pathStr.length > 24) {
    score += 8;
    indicators.push(`High path/query entropy (${pathEntropy} bits/char), consistent with tracking tokens or obfuscation.`);
  }
  if (suspiciousKeywords.length > 0) {
    const kwPoints = Math.min(20, suspiciousKeywords.length * 6);
    score += kwPoints;
    indicators.push(`Credential/action keywords detected in URL: ${suspiciousKeywords.slice(0, 6).join(', ')}.`);
  }
  if (parsed.port && !['80', '443'].includes(parsed.port)) {
    score += 10;
    indicators.push(`Non-standard destination port (:${parsed.port}).`);
  }

  return {
    score: clampScore(score),
    indicators,
    features: {
      urlLength: trimmed.length,
      domainLength: host.length,
      subdomainCount,
      pathDepth,
      dotCount,
      hyphenCount,
      digitRatio,
      hasIpHost,
      hasAtSymbol,
      hasPunycode,
      hasHttps,
      isShortener,
      hasDoubleSlashRedirect,
      domainEntropy,
      pathEntropy,
      tldRisk,
      impersonatedBrand: brandCheck.brand,
      brandDistance: brandCheck.distance,
      suspiciousKeywords,
      urgencyScore: 0,
      credentialCueScore: 0,
      extractedUrlsCount: 1,
      riskyAttachments: [],
      replyToMismatch: false,
    },
  };
}

export function analyzePhishing(input: PhishingInput): ScanRecord {
  const urlStr = (input.url ?? '').trim();
  const emailStr = (input.emailText ?? '').trim();
  const sender = (input.senderHeader ?? '').trim().toLowerCase();
  const replyTo = (input.replyToHeader ?? '').trim().toLowerCase();
  const attachments = (input.attachmentNames ?? '')
    .split(/[,\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const embeddedUrls = emailStr ? extractUrls(emailStr) : [];
  const allUrls = urlStr ? [urlStr, ...embeddedUrls.filter((u) => u !== urlStr)] : embeddedUrls;

  let worstUrlScore = 0;
  let features: PhishingFeatureVector = {
    urlLength: 0,
    domainLength: 0,
    subdomainCount: 0,
    pathDepth: 0,
    dotCount: 0,
    hyphenCount: 0,
    digitRatio: 0,
    hasIpHost: false,
    hasAtSymbol: false,
    hasPunycode: false,
    hasHttps: true,
    isShortener: false,
    hasDoubleSlashRedirect: false,
    domainEntropy: 0,
    pathEntropy: 0,
    tldRisk: 'low',
    suspiciousKeywords: [],
    urgencyScore: 0,
    credentialCueScore: 0,
    extractedUrlsCount: allUrls.length,
    riskyAttachments: [],
    replyToMismatch: false,
  };

  const indicators: string[] = [];

  if (allUrls.length > 0) {
    let bestRes = analyzeSingleUrl(allUrls[0]);
    for (const u of allUrls) {
      const r = analyzeSingleUrl(u);
      if (r.score > bestRes.score) {
        bestRes = r;
      }
    }
    worstUrlScore = bestRes.score;
    features = { ...bestRes.features, extractedUrlsCount: allUrls.length };
    indicators.push(...bestRes.indicators);
  }

  let emailScore = 0;
  if (emailStr) {
    const lowerEmail = emailStr.toLowerCase();
    const matchedUrgency = URGENCY_PHRASES.filter((p) => lowerEmail.includes(p));
    const matchedCred = CREDENTIAL_CUES.filter((p) => lowerEmail.includes(p));
    const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => lowerEmail.includes(kw));

    const urgencyScore = clampScore(matchedUrgency.length * 28);
    const credentialCueScore = clampScore(matchedCred.length * 32);

    features.urgencyScore = urgencyScore;
    features.credentialCueScore = credentialCueScore;
    features.suspiciousKeywords = Array.from(new Set([...features.suspiciousKeywords, ...matchedKeywords])).slice(0, 12);

    if (matchedUrgency.length > 0) {
      emailScore += Math.min(30, matchedUrgency.length * 12);
      indicators.push(`High-pressure urgency phrasing detected: "${matchedUrgency.slice(0, 3).join('", "')}".`);
    }
    if (matchedCred.length > 0) {
      emailScore += Math.min(36, matchedCred.length * 16);
      indicators.push(`Credential or financial harvesting language detected: "${matchedCred.slice(0, 3).join('", "')}".`);
    }
    if (/dear (customer|user|client|valued member|account holder)/i.test(emailStr)) {
      emailScore += 10;
      indicators.push('Generic salutation commonly used in mass phishing campaigns.');
    }
    if (allUrls.length >= 2) {
      emailScore += 6;
      indicators.push(`Email embeds ${allUrls.length} distinct URLs requiring isolated inspection.`);
    }
  }

  if (sender && replyTo) {
    const extractDomain = (hdr: string) => {
      const m = hdr.match(/@([a-z0-9.-]+\.[a-z]{2,})/i);
      return m ? m[1].toLowerCase() : '';
    };
    const sDom = extractDomain(sender);
    const rDom = extractDomain(replyTo);
    if (sDom && rDom && sDom !== rDom) {
      features.replyToMismatch = true;
      emailScore += 22;
      indicators.push(`Sender domain (${sDom}) does not match Reply-To domain (${rDom}).`);
    }
  }

  const riskyAttachments = attachments.filter((name) => RISKY_ATTACHMENTS.some((ext) => name.toLowerCase().endsWith(ext)));
  if (riskyAttachments.length > 0) {
    features.riskyAttachments = riskyAttachments;
    emailScore += Math.min(30, riskyAttachments.length * 18);
    indicators.push(`Risky attachment extension(s) present: ${riskyAttachments.join(', ')}.`);
  }

  // Blend URL and email scores while keeping strongest single vector dominant
  const combinedRaw = allUrls.length > 0 && emailStr
    ? Math.max(worstUrlScore, emailScore) * 0.72 + Math.min(worstUrlScore, emailScore) * 0.42
    : Math.max(worstUrlScore, emailScore);

  const riskScore = clampScore(combinedRaw);
  const severity = classifySeverity(riskScore);
  const confidence = clampScore(Math.min(94, 58 + indicators.length * 5.2));

  let verdict = 'Likely Benign';
  if (riskScore >= 75) verdict = 'Phishing / Malicious';
  else if (riskScore >= 50) verdict = 'Suspicious — Manual Review';
  else if (riskScore >= 30) verdict = 'Low-Risk Anomalies';

  const targetRaw = urlStr ? defangUrl(urlStr) : emailStr ? `Email: ${emailStr.slice(0, 68)}` : 'Empty Submission';
  const recommendations = riskScore >= 60
    ? [
        'Do not open the submitted URL or download any attached files.',
        'Block the sender domain and indicators at your email gateway / DNS sinkhole.',
        'Verify any account notice independently by navigating directly to the official portal.',
        'Check authentication logs for any user who may have clicked or replied.',
      ]
    : riskScore >= 35
      ? [
          'Verify sender identity through an out-of-band channel before responding.',
          'Inspect full SMTP headers (SPF, DKIM, DMARC) in your mail platform.',
          'Monitor domain reputation against PhishTank, OpenPhish, and URLhaus.',
        ]
      : [
          'No strong lexical phishing indicators were triggered.',
          'Remember that lexical analysis alone cannot guarantee safety of compromised legitimate sites.',
        ];

  const summary = indicators.length > 0
    ? `Lexical & NLP heuristic inspection flagged ${indicators.length} risk signal(s) resulting in a ${severity.toLowerCase()} risk score (${riskScore.toFixed(1)}/100). Submitted links were never opened or fetched.`
    : 'No high-risk lexical, brand-impersonation, or urgency indicators detected. Submitted links were never opened or fetched.';

  return {
    id: makeSafeId('phish'),
    ownerId: input.ownerId,
    module: 'phishing',
    targetLabel: truncate(targetRaw, 260),
    verdict,
    riskScore,
    confidence,
    severity,
    engineMode: 'live_heuristic',
    summary,
    indicators: sanitizeList(
      indicators.length > 0 ? indicators : ['HTTPS scheme and standard domain structure with low entropy.'],
      15,
    ),
    recommendations: sanitizeList(recommendations, 10),
    details: {
      defangedUrl: urlStr ? defangUrl(urlStr) : null,
      extractedUrls: embeddedUrls.map(defangUrl),
      features,
      urlScore: worstUrlScore,
      emailScore: clampScore(emailScore),
    },
    createdAt: new Date().toISOString(),
  };
}
