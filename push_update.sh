#!/bin/bash
# FADI — Push all updates to GitHub

RED='\033[0;31m'
GRN='\033[0;32m'
YLW='\033[1;33m'
NC='\033[0m'

echo -e "${RED}FADI — Pushing updates to GitHub${NC}\n"

cd "$(dirname "$0")"

git add .
git status

echo -e "\n${YLW}Commit message (or Enter for default):${NC} "
read -r msg
msg="${msg:-feat: add new modules, fix engine, add GitHub community files}"

git commit -m "$msg"
git push origin main

echo -e "\n${GRN}[✓] FADI updated on GitHub!${NC}"
echo -e "    github.com/MarceloMiva/FADI"
echo -e "    marcelomiva.github.io/FADI\n"
