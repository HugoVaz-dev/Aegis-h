<p align="center">
  <img src="aegis-banner.png" alt="Aegis Shield Recon Banner" width="600">
</p>




# Aegis-h 🛡️🐍

**Aegis-h** is a hybrid network security auditing tool developed in Python. It combines manual discovery techniques with the power of Nmap to ensure full visibility of the attack surface, even against hosts protected by basic firewalls.

---

## 🚀 Key Features | Funcionalidades Principais

* **Hybrid Discovery (Híbrido):** Combines multi-threaded ICMP discovery with Nmap scanning to find "hidden" hosts.
* **OS Fingerprinting:** Uses TTL (Time to Live) logic to infer the operating system (Linux/Unix vs. Windows).
* **CVE Intelligence:** Integrated with the Vulners database to map real-time vulnerabilities.
* **Famous Exploits Mapping:** Automatically identifies high-profile threats like **EternalBlue**, **regreSSHion**, and **Terrapin**.
* **Clean Reporting:** Professional terminal output with filtered banners and severity scoring.

---

## 🛠️ Technologies | Tecnologias Utilizadas

* **Language:** Python 3.x
* **Library:** `python-nmap`
* **System Engine:** Nmap (Network Mapper)
* **OS Environment:** Linux (optimized for Mint/Kali)

---

## 📥 Installation | Instalação

```bash
# Clone the repository
git clone [https://github.com/HugoVaz-dev/Aegis-h.git](https://github.com/HugoVaz-dev/Aegis-h.git)

# Enter the directory
cd Aegis-h

# Install dependencies
pip install -r requirements.txt

# Run the scanner
python3 6projetointegrado.py
