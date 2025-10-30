import re
import sys
import math
from urllib.parse import urlparse, unquote

SUSPICIOUS_SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "bitly.com", "shorturl.at"
]

SUSPICIOUS_TOKENS = [
    "login", "signin", "verification", "account", "secure", "update",
    "confirm", "bank", "secure", "ebay", "paypal", "appleid", "webscr"
]

def hostname_entropy(hostname):
    # Estime une "entropie" simple sur le nom d'hôte (plus c'est élevé, plus étrange)
    if not hostname:
        return 0.0
    s = hostname.replace('.', '')
    freqs = {}
    for ch in s:
        freqs[ch] = freqs.get(ch, 0) + 1
    ent = 0.0
    L = len(s)
    for v in freqs.values():
        p = v / L
        ent -= p * math.log2(p)
    return ent

def looks_like_ip(hostname):
    # IPv4
    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', hostname):
        return True
    # IPv6 inside [] e.g. [::1]
    if hostname.startswith('[') and hostname.endswith(']'):
        return True
    return False

def count_subdomains(hostname):
    if not hostname:
        return 0
    return hostname.count('.')  # includes TLD; more subdomains = suspicious sometimes

def uses_url_shortener(netloc):
    net = netloc.lower()
    for s in SUSPICIOUS_SHORTENERS:
        if net.endswith(s):
            return True
    return False

def has_at_symbol(url):
    return '@' in url

def long_url(url, threshold=75):
    return len(url) > threshold

def suspicious_tld(netloc):
    # Liste minimaliste de TLDs parfois utilisés pour malveillance (exemples)
    tlds = (".tk", ".ml", ".cf", ".ga", ".gq")
    net = netloc.lower()
    for t in tlds:
        if net.endswith(t):
            return True
    return False

def suspicious_tokens_in_path_or_query(url):
    s = url.lower()
    for token in SUSPICIOUS_TOKENS:
        if token in s:
            return True
    return False

def many_query_params(parsed):
    return parsed.query.count('=') >= 4  # heuristique

def suspicious_port(parsed):
    # ports non standard (ex: :8080, :4443) parfois utilisés — pas toujours malveillant
    return parsed.port is not None and parsed.port not in (80, 443)

def odd_punycode(netloc):
    # punycode begins with xn--
    return "xn--" in netloc.lower()

def score_url(url):
    reasons = []
    score = 0.0

    try:
        original = url.strip()
        # try to ensure scheme exists
        if not re.match(r'^[a-zA-Z][a-zA-Z0-9+\-.]*://', original):
            original = 'http://' + original
        parsed = urlparse(original)
        netloc = parsed.netloc
        path = parsed.path or ""
        query = parsed.query or ""
        hostname = netloc.split(':')[0].lower()

        # Rule checks
        if has_at_symbol(original):
            score += 2.5
            reasons.append("Contient '@' (redirection ou confusion possible)")

        if looks_like_ip(hostname):
            score += 2.0
            reasons.append("IP utilisée dans l'URL au lieu d'un nom de domaine")

        if uses_url_shortener(netloc):
            score += 1.5
            reasons.append("URL shortener détecté")

        if long_url(original):
            score += 1.0
            reasons.append("URL très longue (peut masquer la cible réelle)")

        if suspicious_tld(netloc):
            score += 1.0
            reasons.append("TLD rarement utilisé (.tk/.ml/...)")

        if suspicious_tokens_in_path_or_query(original):
            score += 1.5
            reasons.append("Tokens suspects (login, verify, account...) dans le chemin ou la query")

        if many_query_params(parsed):
            score += 0.75
            reasons.append("Beaucoup de paramètres dans la query string")

        if suspicious_port(parsed):
            score += 0.5
            reasons.append("Port non standard utilisé")

        ent = hostname_entropy(hostname)
        if ent > 3.5:
            score += 1.5
            reasons.append(f"Haut niveau d'entropie du hostname ({ent:.2f}) -> nom possiblement généré")

        sd = count_subdomains(hostname)
        if sd >= 3:
            score += 0.75
            reasons.append(f"Beaucoup de sous-domaines ({sd}) — possible tromperie")

        if odd_punycode(netloc):
            score += 1.5
            reasons.append("Punycode détecté (xn--) — possible homograph attack")

        # final normalization (0..10)
        if score < 0:
            score = 0.0
        if score > 10:
            score = 10.0

        # produce verdict
        if score >= 6.0:
            verdict = "HIGH RISK (phishing probable)"
        elif score >= 3.0:
            verdict = "SUSPICIOUS (vérifier)"
        else:
            verdict = "LOW RISK (probablement légitime)"

        return {
            "url": original,
            "score": round(score, 2),
            "verdict": verdict,
            "reasons": reasons,
            "hostname": hostname,
            "entropy": round(ent, 3),
            "subdomains": sd,
            "uses_shortener": uses_url_shortener(netloc)
        }

    except Exception as e:
        return {"url": url, "score": 10.0, "verdict": "ERROR", "reasons": [f"Erreur: {e}"]}

def pretty_print(result):
    print("="*80)
    print(f"URL      : {result['url']}")
    print(f"Hostname : {result.get('hostname')}")
    print(f"Score    : {result['score']} / 10   -> {result['verdict']}")
    if result['reasons']:
        print("Raisons :")
        for r in result['reasons']:
            print("  -", r)
    else:
        print("Raisons : Aucune heuristique suspecte détectée (passe un contrôle plus poussé si besoin).")
    print("="*80)
    print()

def main():
    while True:
        url = input("\nEntrez l'URL à vérifier (ou 'q' pour quitter) : ")
        if url.lower() == 'q':
            break
        if url.strip():
            res = score_url(url)
            pretty_print(res)
        else:
            print("URL invalide. Veuillez entrer une URL valide.")

if __name__ == "__main__":
    main()
