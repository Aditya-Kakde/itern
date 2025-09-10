"""
Fast Filter - Stage 1 implementation for CSE-targeted phishing detection.

Saves:
 - reads CSE canonical domains from /mnt/data/CSE domains.xlsx (sheet1, column 'domain')
 - consumes Kafka topic 'domain_ingest_stream'
 - publishes suspicious candidates to 'domain_candidate_queue' with stage1_findings
"""

import os
import json
import time
import math
import socket
import ssl
import logging
from datetime import datetime, timezone
from collections import defaultdict
from ipwhois import IPWhois

# Kafka
from kafka import KafkaConsumer, KafkaProducer

# Data handling
import pandas as pd
import tldextract

# DNS & whois
import dns.resolver
import dns.exception
import whois

# fuzzy / levenshtein - try common libs, fall back to simple distance
try:
    from rapidfuzz.distance import Levenshtein
    def edit_distance(a, b): return Levenshtein.distance(a, b)
except Exception:
    def edit_distance(a, b):
        # fallback: simple dynamic programming
        la, lb = len(a), len(b)
        dp = [[0]*(lb+1) for _ in range(la+1)]
        for i in range(la+1): dp[i][0] = i
        for j in range(lb+1): dp[0][j] = j
        for i in range(1, la+1):
            for j in range(1, lb+1):
                cost = 0 if a[i-1]==b[j-1] else 1
                dp[i][j] = min(dp[i-1][j]+1, dp[i][j-1]+1, dp[i-1][j-1]+cost)
        return dp[la][lb]

# Optional reputation APIs - user must set keys as env vars
PHISHTANK_API_KEY = os.getenv("PHISHTANK_API_KEY")  # optional
GOOGLE_SAFEBROWSING_KEY = os.getenv("GSB_API_KEY")  # optional

# Logging
logging.basicConfig(level=logging.INFO)
log = logging.getLogger("fastfilter")

# ---- Load CSE canonical domains ------------------------------------------------
CSE_EXCEL_PATH = "C:/Users/hp/Documents/phishing_project/CSE domains.xlsx"  # provided
def load_cse_domains(path=CSE_EXCEL_PATH, col_name='domain'):
    try:
        df = pd.read_excel(path)
        domains = df[col_name].dropna().astype(str).str.strip().tolist()
        # normalize: lower, extract registered domain
        norm = set()
        for d in domains:
            ext = tldextract.extract(d)
            if ext.top_domain_under_public_suffix:
                norm.add(ext.top_domain_under_public_suffix.lower())
            else:
                norm.add(d.lower())
        return sorted(norm)
    except Exception as e:
        log.warning("Could not load CSE domains file: %s", e)
        return []

CSE_DOMAINS = load_cse_domains()
log.info("Loaded %d CSE canonical domains", len(CSE_DOMAINS))

# ---- Utility features ---------------------------------------------------------
def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    ent = -sum((v/len(s)) * math.log2(v/len(s)) for v in freq.values())
    return ent

def extract_registered_domain(url_or_domain: str) -> str:
    ext = tldextract.extract(url_or_domain)
    return ext.top_domain_under_public_suffix.lower() if ext.top_domain_under_public_suffix else url_or_domain.lower()

# Simple homoglyph detection stub: detect mixing of scripts (latin/cyrillic/greek)
def mixed_script_detect(s: str) -> bool:
    has_latin = any('LATIN' in unic for unic in map(lambda c: c.encode('unicode_escape').decode(), s) )
    # fallback simple heuristic: presence of non-ascii characters
    return any(ord(c) > 127 for c in s)

# ---- Lexical Analyzer ---------------------------------------------------------
def lexical_checks(domain: str, cse_domains=CSE_DOMAINS):
    reg = extract_registered_domain(domain)
    length = len(domain)
    ent = shannon_entropy(domain)
    # Levenshtein to nearest CSE registered domain
    best_dist = None
    best_match = None
    for cd in cse_domains:
        d = edit_distance(reg, cd)
        if best_dist is None or d < best_dist:
            best_dist = d
            best_match = cd
    # normalize distance into score [0,1] (smaller distance -> higher typosquat score)
    # FIXED CODE
    best_match_len = len(best_match) if best_match else 0
    max_len = max(len(reg), best_match_len or 1)
    typosquat_score = 1 - (best_dist / max_len) if best_dist is not None else 0.0

    # repeated patterns / long subdomain heuristics
    repeated = any(part.isdigit() or len(part) > 30 for part in domain.split('.'))

    return {
        "registered_domain": reg,
        "length": length,
        "entropy": round(ent, 3),
        "best_cse_match": best_match,
        "levenshtein_distance": int(best_dist) if best_dist is not None else None,
        "typosquat_score": round(typosquat_score, 3),
        "mixed_script": mixed_script_detect(domain),
        "repeated_patterns_flag": repeated
    }

# ---- WHOIS Analyzer ----------------------------------------------------------
def whois_checks(domain: str):
    try:
        w = whois.whois(domain)
        # whois library fields vary; protect against None
        creation = None
        if isinstance(w.creation_date, list):
            creation = w.creation_date[0]
        else:
            creation = w.creation_date
        if isinstance(creation, str):
            try:
                creation = datetime.fromisoformat(creation)
            except Exception:
                creation = None
        age_days = None
        if creation:
            if isinstance(creation, datetime):
                age_days = (datetime.now(timezone.utc) - creation).days
            else:
                # fallback: not parseable
                age_days = None
        privacy = bool(getattr(w, 'registrant', None) is None or getattr(w, 'emails', None) is None)
        registrar = getattr(w, 'registrar', None)
        return {
            "creation_date": str(creation) if creation else None,
            "age_days": age_days,
            "privacy_protected": privacy,
            "registrar": registrar
        }
    except Exception as e:
        log.debug("WHOIS lookup failed for %s: %s", domain, e)
        return {
            "creation_date": None,
            "age_days": None,
            "privacy_protected": None,
            "registrar": None
        }

# ---- DNS Analyzer ------------------------------------------------------------
FREE_HOSTING_INDICATORS = set([
    '000webhostapp.com', 'awardspace.com', 'freehosting.com', 'freehostia.com',
    'googiehost.com', 'herokuapp.com', 'infinityfree.net', 'neocities.org',
    'repl.co', 'surge.sh', 'vercel.app', 'x10hosting.com', 'xtgem.com',
    'wixsite.com', 'wordpress.com'
])


HIGH_RISK_ASNS = set([
    # Hosting providers with significant phishing activity
    13335,  # Cloudflare, Inc. (US)
    22612,  # Namecheap, Inc. (US)
    132203, # Shenzhen Tencent Computer Systems Company Limited (China)
    45102,  # Alibaba (US) Technology Co., Ltd. (US)
    54113,  # Fastly, Inc. (US)
    47846,  # SEDO GmbH (Germany)
    27647,  # Weebly, Inc. (US)
    14061,  # DigitalOcean, LLC (US)
    15169,  # Google LLC (US)
    396982, # Google LLC (US)
    47583,  # Hostinger International Limited (Lithuania)
    22612,  # Namecheap, Inc. (US)
    46606,  # Unified Layer (US)
    8075,   # Microsoft Corporation (US)
    152194, # CTG Server Limited (China)
    19871,  # Network Solutions, LLC (US)
    198953, # Proton66 OOO (Russia)
    16276,  # OVH SAS (France)
    36352,  # ColoCrossing (US)
])

def get_asn_info(ip):
    try:
        ipwhois = IPWhois(ip)
        result = ipwhois.lookup_rdap()
        return result.get('asn', 'Unknown'), result.get('asn_description', 'Unknown')
    except Exception as e:
        print(f"ASN lookup failed for IP {ip}: {e}")
        return None, None

def dns_checks(domain: str):
    results = {
        "nameservers": [],
        "a_records": [],
        "is_free_hosting": False,
        "asn": None,
        "asn_name": None
    }
    try:
        # nameservers
        ns = dns.resolver.resolve(domain, 'NS', lifetime=5)
        results['nameservers'] = [str(r).rstrip('.') for r in ns]
    except Exception as e:
        log.debug("NS lookup failed: %s", e)
    try:
        a = dns.resolver.resolve(domain, 'A', lifetime=5)
        results['a_records'] = [str(r) for r in a]
    except Exception:
        pass
    # check for free hosting indicators in nameservers or registrable domain
    for nsname in results['nameservers']:
        for indicator in FREE_HOSTING_INDICATORS:
            if indicator in nsname:
                results['is_free_hosting'] = True
    # Basic ASN lookup via socket.gethostbyname and whois lookup - best-effort
    try:
        if results['a_records']:
            ip = results['a_records'][0]
            asn, asn_name = get_asn_info(ip)
            results['asn'] = asn
            results['asn_name'] = asn_name
    except Exception as e:
    # Avoid silent failure; log the exception
        print(f"Error processing ASN lookup: {e}")
    return results

# ---- TLS / Certificate Analyzer ------------------------------------------------
def cert_checks(domain: str, port=443, timeout=5):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                # cert is dict with subject, issuer, notBefore, notAfter
                not_before = cert.get('notBefore')
                not_after = cert.get('notAfter')
                subject = cert.get('subject', ())
                issuer = cert.get('issuer', ())
                cn = None
                for tup in subject:
                    for item in tup:
                        if item[0] == 'commonName':
                            cn = item[1]
                # convert cert dates if present
                return {
                    "cert_present": True,
                    "not_before": not_before,
                    "not_after": not_after,
                    "subject_cn": cn,
                    "issuer": str(issuer)
                }
    except Exception as e:
        log.debug("TLS/cert check failed for %s: %s", domain, e)
        return {
            "cert_present": False,
            "not_before": None,
            "not_after": None,
            "subject_cn": None,
            "issuer": None
        }

# ---- Reputation Lookups ------------------------------------------------------
def phishtank_lookup(domain: str):
    # Minimal stub: if you provide PHISHTANK_API_KEY, integrate API here.
    if not PHISHTANK_API_KEY:
        return {"phishtank_hit": None, "phishtank_id": None}
    # If you implement, call PhishTank REST API and return whether known malicious
    return {"phishtank_hit": None, "phishtank_id": None}

def safe_browsing_lookup(url: str):
    # Minimal stub: integrate Google Safe Browsing if GSB_API_KEY provided
    if not GOOGLE_SAFEBROWSING_KEY:
        return {"safebrowsing_hit": None}
    return {"safebrowsing_hit": None}

# ---- Risk scoring helper -----------------------------------------------------
def compute_stage1_score(features: dict) -> float:
    """
    Combine SIGNALS into a lightweight score in [0,1]. This is intentionally simple
    so it runs quickly in stage 1. You can replace with a trained model later.
    """
    score = 0.0
    # lexical: typosquat_score (0..1) maps directly
    score += 0.5 * features.get("lexical", {}).get("typosquat_score", 0.0)
    # WHOIS: new domains (age < 60) add weight
    age = features.get("whois", {}).get("age_days")
    if age is None:
        score += 0.05
    else:
        if age < 60:
            score += 0.2
        elif age < 365:
            score += 0.05
    # DNS: free hosting increases risk
    if features.get("dns", {}).get("is_free_hosting"):
        score += 0.15
    # TLS: no cert -> increase risk slightly
    if not features.get("tls", {}).get("cert_present"):
        score += 0.05
    # Reputation: if phishtank hit -> push high
    if features.get("phishtank", {}).get("phishtank_hit"):
        score = max(score, 0.95)
    # clamp
    return round(min(score, 1.0), 3)

# ---- Main Kafka handler -------------------------------------------------------
KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP", "localhost:9092")
CONSUME_TOPIC = os.getenv("CONSUME_TOPIC", "domain_ingest_stream")
PRODUCE_TOPIC = os.getenv("PRODUCE_TOPIC", "domain_candidate_queue")
GROUP_ID = os.getenv("GROUP_ID", "filter_group")

def run():
    # Producer
    suspicious_producer = KafkaProducer(
        bootstrap_servers=KAFKA_BOOTSTRAP,
        value_serializer=lambda v: json.dumps(v).encode('utf-8')
    )
    consumer = KafkaConsumer(
        CONSUME_TOPIC,
        bootstrap_servers=KAFKA_BOOTSTRAP,
        group_id=GROUP_ID,
        value_deserializer=lambda m: json.loads(m.decode('utf-8')),
        auto_offset_reset='earliest'
    )
    log.info("Fast Filter Service is running... watching topic %s", CONSUME_TOPIC)

    for message in consumer:
        data = message.value
        domain = data.get('domain_name') or data.get('domain') or data.get('url')
        if not domain:
            log.warning("No domain in message, skipping: %s", data)
            continue
        log.info("Processing: %s", domain)

        # Build features
        try:
            features = {}
            features['lexical'] = lexical_checks(domain)
            features['whois'] = whois_checks(extract_registered_domain(domain))
            features['dns'] = dns_checks(extract_registered_domain(domain))
            features['tls'] = cert_checks(extract_registered_domain(domain))
            features['phishtank'] = phishtank_lookup(domain)
            features['safebrowsing'] = safe_browsing_lookup(domain)

            stage1_score = compute_stage1_score({
                "lexical": features['lexical'],
                "whois": features['whois'],
                "dns": features['dns'],
                "tls": features['tls'],
                "phishtank": features['phishtank']
            })

            findings = {
                "generated_utc": datetime.utcnow().isoformat() + "Z",
                "stage1_score": stage1_score,
                "features": features
            }

            # decide threshold (configurable)
            THRESH = float(os.getenv("STAGE1_THRESHOLD", "0.25"))
            if stage1_score >= THRESH:
                log.info("FLAGGED: %s (score=%s). Sending to candidate queue.", domain, stage1_score)
                candidate_message = {
                    "domain_name": domain,
                    "source": data.get('source'),
                    "ingest_time_utc": data.get('timestamp_utc', datetime.utcnow().isoformat() + "Z"),
                    "stage1_findings": findings
                }
                suspicious_producer.send(PRODUCE_TOPIC, value=candidate_message)
                suspicious_producer.flush()
            else:
                log.info("NOT FLAGGED: %s (score=%s).", domain, stage1_score)

        except Exception as e:
            log.exception("Error processing domain %s: %s", domain, e)


if __name__ == "__main__":
    run()