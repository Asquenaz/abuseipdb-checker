import csv
import time
import requests
import urllib3

# Remove o aviso de certificado SSL que estava dando erro no inicio
urllib3.disable_warnings(
    urllib3.exceptions.InsecureRequestWarning
)

# API Key do AbuseIPDB, necessário criar conta
API_KEY = ""

# Arquivo com os IPS a serem analisados 
ARQUIVO_IPS = "IPS.txt"
ARQUIVO_SAIDA = "abuseipdb_resultado.csv"

# Endpoint
URL = "https://api.abuseipdb.com/api/v2/check"

HEADERS = {
    "Key": API_KEY,
    "Accept": "application/json"
}

# Carrega os IPs (Colocar o arquivo na mesma pasta)
with open(ARQUIVO_IPS, "r", encoding="utf-8") as f:
    ips = [linha.strip() for linha in f if linha.strip()]

print(f"[INFO] {len(ips)} IP(s) carregado(s).")
print("[INFO] Consultando AbuseIPDB...\n")

resultados = []

for i, ip in enumerate(ips, start=1):

    try:

        response = requests.get(
            URL,
            headers=HEADERS,
            params={
                "ipAddress": ip,
                "maxAgeInDays": 90
            },
            timeout=30,
            verify=False
        )

        response.raise_for_status()

        data = response.json()["data"]

        score = data.get("abuseConfidenceScore", 0)

        # Apenas IPs com score > 0
        if score > 0:

            resultado = {
                "ip": data.get("ipAddress"),
                "abuse_score": score,
                "country": data.get("countryCode"),
                "isp": data.get("isp"),
                "usage_type": data.get("usageType"),
                "domain": data.get("domain"),
                "reports": data.get("totalReports"),
                "last_reported": data.get("lastReportedAt")
            }

            resultados.append(resultado)

            print(
                f"[ALERTA] "
                f"{ip} | "
                f"Score={score} | "
                f"Reports={resultado['reports']} | "
                f"Domain={resultado['domain']} |"
                f"Country={resultado['country']}"
            )

        time.sleep(1)

    except requests.exceptions.HTTPError as e:

        codigo = e.response.status_code

        if codigo == 401:
            print("\n[ERRO] API Key inválida.")
            break

        elif codigo == 429:
            print(f"\n[RATE LIMIT] Limite da API atingido ao consultar {ip}.")
            break

        else:
            print(f"\n[HTTP ERROR] {ip} - HTTP {codigo}")

    except Exception as e:

        print(f"\n[ERRO] {ip} - {str(e)}")

# Salva CSV apenas com score > 0
with open(
    ARQUIVO_SAIDA,
    "w",
    newline="",
    encoding="utf-8-sig"
) as csvfile:

    campos = [
        "ip",
        "abuse_score",
        "country",
        "isp",
        "usage_type",
        "domain",
        "reports",
        "last_reported"
    ]

    writer = csv.DictWriter(
        csvfile,
        fieldnames=campos
    )

    writer.writeheader()
    writer.writerows(resultados)

print("\n----------------------------------------")
print(f"[OK] Total de IPs analisados: {len(ips)}")
print(f"[OK] IPs com Score > 0: {len(resultados)}")
print(f"[OK] Resultado salvo em: {ARQUIVO_SAIDA}")
print("----------------------------------------")
