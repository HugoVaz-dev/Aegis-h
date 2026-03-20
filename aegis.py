import nmap
import subprocess
import threading
from datetime import datetime

# Defining Collors /Cores para o terminal 
RED = '\033[91m'
YELLOW = '\033[93m'
GREEN = '\033[92m'
CYAN = '\033[96m'
BOLD = '\033[1m'
RESET = '\033[0m'

# Dictinary of famous vulnerabilities / Dicionário Expandido de Vulnerabilidades Famosas
FAMOUS_VULNS = {
    "CVE-2017-0144": "EternalBlue (RCE Crítico em SMB)",
    "CVE-2019-0708": "BlueKeep (RCE Crítico em RDP)",
    "CVE-2023-48795": "Terrapin Attack (Falha de Prefixo SSH)",
    "CVE-2024-6387": "regreSSHion (RCE Crítico em OpenSSH)",
    "CVE-2017-8798": "MiniUPnP Stack Overflow (Controle de Roteador)",
    "CVE-2024-39894": "OpenSSH Resource Exhaustion",
    "CVE-2025-26465": "OpenSSH Auth Bypass Attempt (Falha Recente)",
    "CVE-2025-26466": "OpenSSH Logic Flaw",
    "CVE-2024-47176": "CUPS RCE (Falha Crítica de Impressão)"
}

def infer_os_ttl(ip):
    try:
        res = subprocess.check_output(["ping", "-c", "1", "-W", "1", ip]).decode()
        if "ttl=64" in res.lower(): return f"{CYAN}Linux/Unix{RESET}"
        if "ttl=128" in res.lower(): return f"{CYAN}Windows{RESET}"
        return f"{YELLOW}Indeterminado{RESET}"
    except: return f"{RED}Inalcançável{RESET}"

def manual_ping_discovery(prefix):
    """Fase 1: Descoberta manual (ThreadPool)"""
    active_hosts = []
    def ping_ip(ip):
        if subprocess.run(["ping", "-c", "1", "-W", "0.8", ip], stdout=subprocess.DEVNULL).returncode == 0:
            active_hosts.append(ip)
    
    threads = [threading.Thread(target=ping_ip, args=(f"{prefix}.{i}",)) for i in range(1, 255)]
    for t in threads: t.start()
    for t in threads: t.join()
    return active_hosts

def run_ultimate_scan(prefix):
    manual_hosts = manual_ping_discovery(prefix)
    if not manual_hosts:
        print(f"{RED}[!] Nenhum host encontrado na rede.{RESET}")
        return

    nm = nmap.PortScanner()
    print(f"\n{GREEN}{BOLD}[*] Auditoria Híbrida Profissional Iniciada: {datetime.now()}{RESET}")
    print(f"{GREEN}[*] Alvos ativos: {len(manual_hosts)}{RESET}\n")
    
    # -sV: Versão / --script vulners: CVEs / smb-vuln-ms17-010: EternalBlue Check
    nm.scan(hosts=" ".join(manual_hosts), arguments='-sV --script vulners,smb-vuln-ms17-010 -F -Pn')

    for host in manual_hosts:
        if host in nm.all_hosts():
            os_guess = infer_os_ttl(host)
            print("=" * 70)
            print(f"IP: {BOLD}{YELLOW}{host}{RESET} | SO: {os_guess}")
            print("-" * 70)

            for proto in nm[host].all_protocols():
                for port in sorted(nm[host][proto].keys()):
                    service = nm[host][proto][port]
                    name = service.get('name', 'unknown')
                    prod = service.get('product', '')
                    ver = service.get('version', '')
                    banner = f"{name} {prod} {ver}".strip()
                    
                    print(f"Porta: {BOLD}{port}/tcp{RESET} | Banner: {banner}")

                    # if we identify any vulnerabilities Se houver vulnerabilidades identificadas
                    if 'script' in service:
                        scripts = service['script']
                        
                        # specifical check for EternalBlues Check específico para o Windows/EternalBlue
                        if 'smb-vuln-ms17-010' in scripts:
                            print(f"\n{RED}{BOLD}🔥 VULNERABILIDADES IDENTIFICADAS:{RESET}")
                            print(f"  • {RED}MS17-010 (VULNERÁVEL) -> EternalBlue (RCE Crítico em SMB){RESET}")
                        
                        # Check de CVEs via vulners
                        if 'vulners' in scripts:
                            if '🔥 VULNERABILIDADES IDENTIFICADAS:' not in str(service): # Evita duplicar header
                                print(f"\n{RED}{BOLD}🔥 VULNERABILIDADES IDENTIFICADAS:{RESET}")
                                
                            lines = [line.strip() for line in scripts['vulners'].split('\n') if 'CVE-' in line]
                            for line in lines[:7]: # Mostra as 7 principais
                                parts = line.split()
                                if len(parts) >= 2:
                                    cve_id, score = parts[0], parts[1]
                                    # Cor baseada no risco (Score >= 7 é Vermelho)
                                    color = RED if float(score) >= 7.0 else YELLOW
                                    vuln_name = FAMOUS_VULNS.get(cve_id, "Vulnerabilidade Identificada")
                                    print(f"  • {color}{cve_id} ({score}) -> {vuln_name}{RESET}")
            print("=" * 70)

if __name__ == "__main__":
    prefix = input("Digite o prefixo da rede (ex: 192.168.0): ")
    run_ultimate_scan(prefix)
