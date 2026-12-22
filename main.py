
import re
import ipaddress
from urllib.parse import urlparse
from datetime import datetime

# ==========================================
#       DJIBOUTI CYBERSHIELD
#       Version 1.0
# ==========================================

APP_NAME = "DJIBOUTI CYBERSHIELD"

# Domaines officiels à renseigner uniquement
# après vérification auprès des organismes concernés.
OFFICIAL_DOMAINS = {
    "waafi": [],
    "d-money": [],
    "djibouti telecom": []
}

BRANDS = {
    "waafi": ["waafi"],
    "d-money": ["d-money", "dmoney"],
    "djibouti telecom": ["djiboutitelecom",
                         "djibouti-telecom"]
}

SUSPICIOUS_WORDS = [
    "free", "bonus", "reward", "gift",
    "promotion", "prize", "winner",
    "gratuit", "cadeau", "gain",
    "recompense", "recompense"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "cutt.ly", "is.gd"
]


def normalize_url(value):
    """Prépare une URL pour son analyse."""
    value = value.strip()

    if not value:
        return None

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "https://" + value

    return value


def analyze_url(value):

    score = 0
    alerts = []

    url = normalize_url(value)

    if not url:
        return 0, ["Aucune adresse fournie."]

    parsed = urlparse(url)
    host = parsed.hostname

    if not host:
        return 0, ["Adresse URL invalide ou impossible à analyser."]

    host = host.lower().rstrip(".")

    # 1. Vérification du protocole
    if parsed.scheme.lower() == "http":
        score += 15
        alerts.append(
            "Connexion HTTP : les données ne sont pas "
            "protégées par HTTPS."
        )

    # 2. Présence de @ dans l'adresse
    if "@" in parsed.netloc:
        score += 25
        alerts.append(
            "Présence du caractère @ dans la partie réseau de l'URL."
        )

    # 3. Adresse IP utilisée comme domaine
    try:
        ipaddress.ip_address(host)
        score += 20
        alerts.append(
            "L'adresse utilise directement une adresse IP."
        )
    except ValueError:
        pass

    # 4. Nom de domaine internationalisé
    if "xn--" in host:
        score += 20
        alerts.append(
            "Nom de domaine internationalisé : "
            "vérification supplémentaire recommandée."
        )

    # 5. Raccourcisseurs de liens
    if host in SHORTENERS:
        score += 15
        alerts.append(
            "Lien raccourci : la destination réelle "
            "n'est pas visible directement."
        )

    # 6. Mots suspects
    for word in SUSPICIOUS_WORDS:
        if word in url.lower():
            score += 10
            alerts.append(
                f"Mot associé à une offre attractive détecté : {word}"
            )

    # 7. Recherche des noms de marques
    for brand, keywords in BRANDS.items():

        found = any(keyword in host for keyword in keywords)

        if found:

            trusted_domains = OFFICIAL_DOMAINS.get(brand, [])

            trusted = any(
                host == domain or host.endswith("." + domain)
                for domain in trusted_domains
            )

            if trusted:
                alerts.append(
                    f"Le domaine correspond à une entrée "
                    f"de la liste de confiance : {brand}."
                )
            else:
                score += 25
                alerts.append(
                    f"Nom de marque détecté dans un domaine "
                    f"non vérifié : {brand}."
                )

    # Limiter le score à 100
    score = min(score, 100)

    # Classification indicative
    if score >= 60:
        level = "RISQUE ÉLEVÉ"
    elif score >= 30:
        level = "RISQUE MOYEN"
    else:
        level = "RISQUE FAIBLE"

    return score, alerts, level


def extract_urls(message):
    """Extrait les URL présentes dans un message."""
    pattern = r"https?://[^\s<>\"']+|www\.[^\s<>\"']+"
    return re.findall(pattern, message, re.IGNORECASE)


def analyze_message(message):

    urls = extract_urls(message)

    print("\n--- ANALYSE DU MESSAGE ---")

    if not urls:
        print("Aucun lien détecté dans le message.")
        print("Une analyse du texte seul reste à développer.")
        return

    for url in urls:
        print("\nLien détecté :", url)
        display_result(url)


def display_result(url):

    result = analyze_url(url)

    if len(result) == 2:
        score, alerts = result
        print("Analyse impossible :", alerts[0])
        return

    score, alerts, level = result

    print("\nRésultat de l'analyse")
    print("-------------------------")
    print("Score indicatif :", score, "/100")
    print("Niveau :", level)

    if alerts:
        print("\nIndicateurs détectés :")

        for alert in alerts:
            print("-", alert)

    else:
        print("\nAucun indicateur connu détecté.")

    print(
        "\nAttention : ce résultat est indicatif. "
        "Il ne prouve ni la légitimité ni la fraude d'un site."
    )


def main():

    print("=" * 45)
    print("       DJIBOUTI CYBERSHIELD")
    print("    Protection contre les cyberarnaques")
    print("=" * 45)

    while True:

        print("\nMENU PRINCIPAL")
        print("1. Analyser une URL")
        print("2. Analyser un message")
        print("3. Quitter")

        choice = input("\nVotre choix : ").strip()

        if choice == "1":

            url = input("\nEntrez le lien à analyser : ")
            display_result(url)

        elif choice == "2":

            message = input("\nCollez le message suspect : ")
            analyze_message(message)

        elif choice == "3":

            print("\nMerci d'avoir utilisé Djibouti CyberShield.")
            break

        else:

            print("\nChoix invalide. Réessayez.")


if __name__ == "__main__":
    main()
