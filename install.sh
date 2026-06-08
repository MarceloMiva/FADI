#!/bin/bash
# FADI — Full Attack & Defense Interface
# Installation Script — Termux & Kali Linux

RED='\033[0;31m'
GRN='\033[0;32m'
YLW='\033[1;33m'
CYN='\033[0;36m'
NC='\033[0m'

echo -e "${RED}"
cat << 'BANNER'
███████╗ █████╗ ██████╗ ██╗
██╔════╝██╔══██╗██╔══██╗██║
█████╗  ███████║██║  ██║██║
██╔══╝  ██╔══██║██║  ██║██║
██║     ██║  ██║██████╔╝██║
╚═╝     ╚═╝  ╚═╝╚═════╝ ╚═╝
BANNER
echo -e "${NC}"
echo -e "${YLW}Full Attack & Defense Interface — Installer${NC}"
echo -e "${CYN}Built in Termux. Feared on Kali.${NC}\n"

# Detect environment
if [ -d "/data/data/com.termux" ]; then
    ENV="termux"
    echo -e "${GRN}[+] Environment: Termux${NC}"
elif command -v apt &>/dev/null; then
    ENV="kali"
    echo -e "${GRN}[+] Environment: Kali/Debian${NC}"
else
    ENV="generic"
    echo -e "${YLW}[~] Environment: Generic Linux${NC}"
fi

echo ""

# Update package manager
echo -e "${CYN}[*] Updating packages...${NC}"
if [ "$ENV" == "termux" ]; then
    pkg update -y && pkg upgrade -y
    pkg install -y python git libzmq openssl libjpeg-turbo
elif [ "$ENV" == "kali" ]; then
    sudo apt update -y
    sudo apt install -y python3 python3-pip git libssl-dev
fi

echo -e "${GRN}[+] Packages updated${NC}"

# Python dependencies
echo -e "\n${CYN}[*] Installing Python dependencies...${NC}"
if [ "$ENV" == "termux" ]; then
    pip install rich requests dnspython Pillow python-whois jinja2 qrcode pycryptodome textual
else
    pip3 install -r requirements.txt
fi

echo -e "${GRN}[+] Python dependencies installed${NC}"

# Create required directories
echo -e "\n${CYN}[*] Setting up directories...${NC}"
mkdir -p reports/sessions wordlists templates/phishing
touch config/api_keys.json
if [ ! -s config/api_keys.json ]; then
    echo '{"virustotal":"","hibp":"","shodan":"","securitytrails":"","otx_alienvault":""}' > config/api_keys.json
fi

# Make executable
chmod +x fadi.py
echo -e "${GRN}[+] Directories ready${NC}"

# Optional: alias
echo -e "\n${CYN}[*] Creating alias...${NC}"
ALIAS_LINE="alias fadi='python $(pwd)/fadi.py'"
if [ "$ENV" == "termux" ]; then
    echo "$ALIAS_LINE" >> ~/.bashrc
    echo -e "${GRN}[+] Alias added to ~/.bashrc${NC}"
    echo -e "${YLW}    Run: source ~/.bashrc${NC}"
else
    echo "$ALIAS_LINE" >> ~/.zshrc 2>/dev/null || echo "$ALIAS_LINE" >> ~/.bashrc
    echo -e "${GRN}[+] Alias added to shell config${NC}"
fi

echo ""
echo -e "${RED}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GRN}[✓] FADI installation complete!${NC}"
echo -e "${RED}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo -e "  Run FADI with:  ${YLW}python fadi.py${NC}"
echo -e "  Or after alias: ${YLW}fadi${NC}"
echo ""
echo -e "  ${CYN}Add API keys to config/api_keys.json${NC}"
echo -e "  ${CYN}for VirusTotal, HIBP, Shodan enrichment${NC}"
echo ""
echo -e "${RED}  Built in Termux. Feared on Kali.${NC}"
echo ""
