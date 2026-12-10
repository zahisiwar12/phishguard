import ipaddress
import re
from urllib.parse import urlsplit


def extraire(url):
    url = str(url).strip()
    if "://" not in url:
        url = "https://" + url
    schema, reste = url.split("://", 1)
    reste = re.sub(r"^www\.", "", reste, flags=re.IGNORECASE).rstrip("/")
    complet = schema.lower() + "://" + reste

    try:
        domaine = urlsplit(complet).hostname or ""
    except ValueError:
        domaine = re.split(r"[/?#]", reste)[0].lower()

    try:
        ipaddress.ip_address(domaine)
        est_ip = 1
    except ValueError:
        est_ip = 0

    morceaux = domaine.split(".")
    tld = "ip" if est_ip else (morceaux[-1] if len(morceaux) > 1 else "inconnu")

    n = max(len(reste), 1)
    obfusques = 3 * len(re.findall(r"%[0-9a-fA-F]{2}", reste))
    lettres = sum(c.isalpha() for c in reste)
    chiffres = sum(c.isdigit() for c in reste)
    egal = reste.count("=")
    question = reste.count("?")
    esperluette = reste.count("&")
    autres = sum(not c.isalnum() and c not in "=?&./" for c in reste)

    return {
        "URLLength": len(complet),
        "DomainLength": len(domaine),
        "IsDomainIP": est_ip,
        "TLDLength": len(tld),
        "NoOfSubDomain": 0 if est_ip else max(len(morceaux) - 2, 0),
        "HasObfuscation": int(obfusques > 0),
        "NoOfObfuscatedChar": obfusques,
        "ObfuscationRatio": obfusques / n,
        "NoOfLettersInURL": lettres,
        "LetterRatioInURL": lettres / n,
        "NoOfDegitsInURL": chiffres,
        "DegitRatioInURL": chiffres / n,
        "NoOfEqualsInURL": egal,
        "NoOfQMarkInURL": question,
        "NoOfAmpersandInURL": esperluette,
        "NoOfOtherSpecialCharsInURL": autres,
        "SpacialCharRatioInURL": (egal + question + esperluette + autres) / n,
        "IsHTTPS": int(schema.lower() == "https"),
        "TLD": tld,
    }
