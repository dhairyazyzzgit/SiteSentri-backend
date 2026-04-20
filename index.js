import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import axios from "axios";

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());

const BRANDS = ["amazon", "google", "paypal", "facebook", "apple", "microsoft"];

const TRUSTED_DOMAINS = [
  "amazon.com",
  "amazon.in",
  "google.com",
  "google.co.in",
  "paypal.com",
  "facebook.com",
  "apple.com",
  "microsoft.com",
];

const RISKY_TLDS = ["xyz", "top", "click", "shop", "buzz", "info", "live", "fit", "rest"];
const SUSPICIOUS_TLD_TYPOS = ["coim", "c0m", "cm", "con", "comm", "ogn", "nett"];

const SUSPICIOUS_WORDS = [
  "verify",
  "secure",
  "update",
  "wallet",
  "bank",
  "otp",
  "reset-password",
  "confirm",
  "unlock",
  "recover",
  "password",
   "free",
  "win",
  "gift",
  "offer",
  "deal",
  "bonus",
  "reward",
  "claim",
  "urgent",
  "limited",
  "trick",
  "bill",
];

function normalizeUrl(input) {
  let url = input.trim();

  if (!url.startsWith("http://") && !url.startsWith("https://")) {
    url = `https://${url}`;
  }

  return new URL(url).toString();
}

function levenshtein(a, b) {
  const rows = a.length + 1;
  const cols = b.length + 1;
  const matrix = Array.from({ length: rows }, () => Array(cols).fill(0));

  for (let i = 0; i < rows; i++) matrix[i][0] = i;
  for (let j = 0; j < cols; j++) matrix[0][j] = j;

  for (let i = 1; i < rows; i++) {
    for (let j = 1; j < cols; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      matrix[i][j] = Math.min(
        matrix[i - 1][j] + 1,
        matrix[i][j - 1] + 1,
        matrix[i - 1][j - 1] + cost
      );
    }
  }

  return matrix[a.length][b.length];
}

function getHeuristicSignals(url) {
  const penalties = [];
  const parsed = new URL(url);

  const hostname = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname.toLowerCase();
  const fullUrl = url.toLowerCase();

  const domainParts = hostname.split(".");
  const rootDomain = domainParts[0] || "";
  const compactRoot = rootDomain.replace(/[^a-z0-9]/g, "");
  const tld = domainParts[domainParts.length - 1] || "";
  const secondLastPart = domainParts.length > 1 ? domainParts[domainParts.length - 2] : "";
  const hyphenCount = (hostname.match(/-/g) || []).length;

  let suspiciousWordMatches = 0;
  let brandMatched = false;
  let embedsTrustedDomain = false;

  if (parsed.protocol !== "https:") {
    penalties.push({ points: 20, reason: "Website is not using HTTPS" });
  }

  if (RISKY_TLDS.includes(tld)) {
    penalties.push({
      points: 18,
      reason: `Uses higher-risk top-level domain: .${tld}`,
    });
  }

  if (SUSPICIOUS_TLD_TYPOS.includes(tld) || SUSPICIOUS_TLD_TYPOS.includes(secondLastPart)) {
    penalties.push({
      points: 40,
      reason: "Domain uses a suspicious extension pattern",
    });
  }

  if (hyphenCount >= 1) {
    penalties.push({
      points: hyphenCount >= 2 ? 18 : 10,
      reason: "Hyphenated domain can be suspicious",
    });
  }

  if (domainParts.length > 3) {
    penalties.push({
      points: 20,
      reason: "Too many domain levels / subdomains",
    });
  }

  if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
    penalties.push({
      points: 25,
      reason: "Uses IP address instead of a domain name",
    });
  }

  if (fullUrl.includes("@")) {
    penalties.push({
      points: 25,
      reason: "Contains @ symbol, which can hide the real destination",
    });
  }

  if (url.length > 90) {
    penalties.push({
      points: 8,
      reason: "Very long URL",
    });
  }

  for (const word of SUSPICIOUS_WORDS) {
    if (fullUrl.includes(word)) {
      suspiciousWordMatches += 1;
      penalties.push({
        points: 7,
        reason: `Contains suspicious term: ${word}`,
      });
    }
  }

  if (suspiciousWordMatches >= 2) {
    penalties.push({
      points: 12,
      reason: "Multiple suspicious phishing-style terms detected",
    });
  }

  for (const brand of BRANDS) {
    const distance = levenshtein(compactRoot, brand);

    if (compactRoot !== brand && distance > 0 && distance <= 2) {
      brandMatched = true;
      penalties.push({
        points: 45,
        reason: `Domain closely mimics '${brand}'`,
      });
    }

    if (hostname.includes(brand) && compactRoot !== brand) {
      brandMatched = true;
      penalties.push({
        points: 25,
        reason: `Possible impersonation of ${brand}`,
      });
    }
  }

  for (const trusted of TRUSTED_DOMAINS) {
    const distance = levenshtein(hostname, trusted);

    if (hostname !== trusted && distance > 0 && distance <= 2) {
      penalties.push({
        points: 50,
        reason: `Hostname closely mimics trusted domain '${trusted}'`,
      });
    }

    if (hostname !== trusted && hostname.includes(trusted)) {
      embedsTrustedDomain = true;
      penalties.push({
        points: 55,
        reason: `Hostname embeds trusted domain '${trusted}' inside a larger suspicious hostname`,
      });
    }
  }

  if (
    pathname.includes("/login") ||
    pathname.includes("/verify") ||
    pathname.includes("/account") ||
    pathname.includes("/signin") ||
    pathname.includes("/reset")
  ) {
    penalties.push({
      points: 8,
      reason: "Sensitive-looking path detected",
    });
  }

  if (brandMatched && suspiciousWordMatches >= 1) {
    penalties.push({
      points: 20,
      reason: "Brand name combined with suspicious phishing terms",
    });
  }

  if (RISKY_TLDS.includes(tld) && suspiciousWordMatches >= 1) {
    penalties.push({
      points: 10,
      reason: "Risky TLD combined with phishing-style wording",
    });
  }

  if (embedsTrustedDomain && RISKY_TLDS.includes(tld)) {
    penalties.push({
      points: 25,
      reason: "Trusted brand/domain embedded inside a risky top-level domain",
    });
  }

  return penalties;
}

async function getDomainAgeSignals(url) {
  const penalties = [];
  const hostname = new URL(url).hostname;

  try {
    const response = await axios.get(`https://rdap.org/domain/${hostname}`, {
      timeout: 8000,
      headers: {
        Accept: "application/rdap+json, application/json",
      },
    });

    const events = response.data?.events || [];
    const registrationEvent = events.find((event) => {
      const action = event.eventAction?.toLowerCase() || "";
      return action.includes("registration") || action.includes("created");
    });

    const createdDate = registrationEvent?.eventDate;

    if (!createdDate) {
      return {
        penalties,
        createdDate: null,
        ageDays: null,
      };
    }

    const ageDays = Math.floor(
      (Date.now() - new Date(createdDate).getTime()) / (1000 * 60 * 60 * 24)
    );

    if (ageDays < 30) {
      penalties.push({ points: 35, reason: "Very newly registered domain" });
    } else if (ageDays < 90) {
      penalties.push({ points: 20, reason: "Recently registered domain" });
    } else if (ageDays < 180) {
      penalties.push({ points: 10, reason: "Relatively young domain" });
    }

    return {
      penalties,
      createdDate,
      ageDays,
    };
  } catch {
    return {
      penalties,
      createdDate: null,
      ageDays: null,
    };
  }
}

async function getSafeBrowsingSignals(url) {
  const penalties = [];
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;

  console.log("SAFE BROWSING KEY:", apiKey ? "FOUND" : "MISSING");
  console.log("SAFE BROWSING CHECKING:", url);

  if (!apiKey) {
    return {
      penalties,
      matched: false,
      skipped: true,
      reason: "Safe Browsing API key not configured",
    };
  }

  try {
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${apiKey}`;

    const payload = {
      client: {
        clientId: "sitesentri",
        clientVersion: "1.0.0",
      },
      threatInfo: {
      threatTypes: [
  "MALWARE",
  "SOCIAL_ENGINEERING",
  "UNWANTED_SOFTWARE",
  "POTENTIALLY_HARMFUL_APPLICATION",
],
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url }],
      },
    };

    const response = await axios.post(endpoint, payload, {
      timeout: 8000,
      headers: {
        "Content-Type": "application/json",
      },
    });

    const matches = response.data?.matches || [];
    console.log("SAFE BROWSING RAW RESPONSE:", JSON.stringify(response.data, null, 2));

    if (matches.length > 0) {
      penalties.push({
        points: 100,
        reason: "Google Safe Browsing flagged this URL",
      });
    }

    return {
      penalties,
      matched: matches.length > 0,
      matches,
      skipped: false,
    };
  } catch (error) {
    console.log(
      "SAFE BROWSING ERROR:",
      error.response?.status,
      JSON.stringify(error.response?.data, null, 2) || error.message
    );

    return {
      penalties,
      matched: false,
      skipped: false,
      error: error.response?.data || error.message,
    };
  }
}

async function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function getUrlscanSignals(url) {
  const penalties = [];
  const apiKey = process.env.URLSCAN_API_KEY;
  console.log("URLSCAN KEY:", apiKey ? "FOUND" : "MISSING");
console.log("SUBMITTING TO URLSCAN:", url);

  if (!apiKey) {
    return {
      penalties,
      submitted: false,
      completed: false,
      skipped: true,
      reason: "urlscan API key not configured",
    };
  }

  try {
    const submitResponse = await axios.post(
      "https://urlscan.io/api/v1/scan/",
      {
        url,
        visibility: "unlisted",
      },
      {
        timeout: 10000,
        headers: {
          "API-Key": apiKey,
          "Content-Type": "application/json",
        },
      }
    );

    const scanId = submitResponse.data?.uuid;
    console.log("URLSCAN SCAN ID:", scanId);

    if (!scanId) {
      return {
        penalties,
        submitted: true,
        completed: false,
        skipped: false,
        error: "urlscan did not return a scan id",
      };
    }

    let resultData = null;

    for (let attempt = 0; attempt < 8; attempt++) {
      await sleep(2500);

      try {
        const resultResponse = await axios.get(
          `https://urlscan.io/api/v1/result/${scanId}/`,
          {
            timeout: 10000,
            headers: {
              "API-Key": apiKey,
            },
          }
        );

        resultData = resultResponse.data;
        break;
      } catch (error) {
        const status = error.response?.status;
        if (status === 404) {
          continue;
        }
        throw error;
      }
    }

    if (!resultData) {
      return {
        penalties,
        submitted: true,
        completed: false,
        skipped: false,
        scanId,
        reason: "urlscan result not ready in time",
      };
    }

    const verdicts = resultData?.verdicts || {};
    const overallMalicious = verdicts?.overall?.malicious === true;
    const overallScore = verdicts?.overall?.score ?? null;
    const urlscanThreat = verdicts?.urlscan?.categories || [];
    const brand = verdicts?.brand?.brand ?? null;
    const brandIsPhishing = verdicts?.brand?.verdict === "phishing";

    if (overallMalicious) {
      penalties.push({
        points: 60,
        reason: "urlscan marked this scan as malicious",
      });
    }

    if (typeof overallScore === "number" && overallScore > 0) {
      penalties.push({
        points: Math.min(25, overallScore),
        reason: `urlscan assigned a non-zero risk score (${overallScore})`,
      });
    }

    if (brandIsPhishing) {
      penalties.push({
        points: 45,
        reason: brand
          ? `urlscan detected phishing / impersonation targeting ${brand}`
          : "urlscan detected phishing / brand impersonation",
      });
    }

    if (Array.isArray(urlscanThreat) && urlscanThreat.length > 0) {
      penalties.push({
        points: 20,
        reason: `urlscan categorized the page as: ${urlscanThreat.join(", ")}`,
      });
    }

    return {
      penalties,
      submitted: true,
      completed: true,
      skipped: false,
      scanId,
      overallMalicious,
      overallScore,
      brand,
      brandIsPhishing,
      categories: urlscanThreat,
    };
  } catch (error) {
    return {
      penalties,
      submitted: false,
      completed: false,
      skipped: false,
      error: error.response?.data || error.message,
    };
  }
}

app.get("/", (_req, res) => {
  res.json({ message: "SiteSentri backend running" });
});

app.get("/api/health", (_req, res) => {
  res.json({ ok: true });
});

app.post("/api/analyze", async (req, res) => {
  try {
    const rawUrl = req.body?.url;

    if (!rawUrl || !rawUrl.trim()) {
      return res.status(400).json({
        error: "URL is required",
      });
    }

    const normalizedUrl = normalizeUrl(rawUrl);

    const heuristicPenalties = getHeuristicSignals(normalizedUrl);

    // Step 1: run Safe Browsing first (and domain age in parallel if you want)
 const [domainAgeData, safeBrowsingData] = await Promise.all([
  getDomainAgeSignals(normalizedUrl),
  getSafeBrowsingSignals(normalizedUrl),
]);
console.log("SAFE BROWSING RESULT OBJECT:", JSON.stringify(safeBrowsingData, null, 2));

    // Step 2: if Google Safe Browsing matched, return immediately
    if (safeBrowsingData.matched) {
      const reasons = [
        "Flagged by Google Safe Browsing",
        ...safeBrowsingData.penalties.map((item) => item.reason),
      ];

      return res.json({
        url: normalizedUrl,
        score: 0,
        verdict: "Dangerous",
        reasons,
        domainAge: domainAgeData.ageDays,
        createdDate: domainAgeData.createdDate,
        checks: {
          heuristics: {
            enabled: true,
            penaltyCount: heuristicPenalties.length,
          },
          domainAge: {
            enabled: true,
            ageDays: domainAgeData.ageDays,
            createdDate: domainAgeData.createdDate,
          },
          safeBrowsing: {
            enabled: true,
            skipped: safeBrowsingData.skipped || false,
            matched: true,
            error: safeBrowsingData.error || null,
            matches: safeBrowsingData.matches || [],
          },
          urlscan: {
            enabled: true,
            skipped: true,
            submitted: false,
            completed: false,
            scanId: null,
            overallMalicious: false,
            overallScore: null,
            brand: null,
            brandIsPhishing: false,
            categories: [],
            error: null,
          },
        },
      });
    }

    // Step 3: only now run urlscan
    const urlscanData = await getUrlscanSignals(normalizedUrl);

    let score = 100;
    const reasons = [];

    for (const item of heuristicPenalties) {
      score -= item.points;
      reasons.push(item.reason);
    }

    for (const item of domainAgeData.penalties) {
      score -= item.points;
      reasons.push(item.reason);
    }

    for (const item of safeBrowsingData.penalties) {
      score -= item.points;
      reasons.push(item.reason);
    }

    for (const item of urlscanData.penalties) {
      score -= item.points;
      reasons.push(item.reason);
    }

    if (urlscanData.overallMalicious) {
      reasons.push("urlscan detected malicious behavior");
    }

    score = Math.max(0, Math.min(100, score));

    let verdict = "Safe";
    if (urlscanData.overallMalicious) {
      verdict = "Dangerous";
      score = Math.min(score, 20);
    } else {
      if (score < 85) verdict = "Suspicious";
      if (score < 60) verdict = "Dangerous";
    }

    if (reasons.length === 0) {
      reasons.push("No major risk indicators detected by current checks");
    }

    return res.json({
      url: normalizedUrl,
      score,
      verdict,
      reasons,
      domainAge: domainAgeData.ageDays,
      createdDate: domainAgeData.createdDate,
      checks: {
        heuristics: {
          enabled: true,
          penaltyCount: heuristicPenalties.length,
        },
        domainAge: {
          enabled: true,
          ageDays: domainAgeData.ageDays,
          createdDate: domainAgeData.createdDate,
        },
        safeBrowsing: {
          enabled: true,
          skipped: safeBrowsingData.skipped || false,
          matched: safeBrowsingData.matched || false,
          error: safeBrowsingData.error || null,
          matches: safeBrowsingData.matches || [],
        },
        urlscan: {
          enabled: true,
          skipped: urlscanData.skipped || false,
          submitted: urlscanData.submitted || false,
          completed: urlscanData.completed || false,
          scanId: urlscanData.scanId || null,
          overallMalicious: urlscanData.overallMalicious || false,
          overallScore: urlscanData.overallScore ?? null,
          brand: urlscanData.brand || null,
          brandIsPhishing: urlscanData.brandIsPhishing || false,
          categories: urlscanData.categories || [],
          error: urlscanData.error || null,
        },
      },
    });
  } catch (error) {
    return res.status(500).json({
      error: "Failed to analyze URL",
      details: error.message,
    });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});