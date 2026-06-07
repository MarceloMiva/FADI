"""FADI Module: SNMP Community String Brute-Forcer | Category: Network"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "SNMP Community Brute-Forcer"
    description = "Brute-forces SNMP community strings on authorized network devices"
    category = "network"
    tags = ["snmp", "network", "bruteforce", "audit"]
    termux = True
    kali   = True
    dependencies = ["pysnmp"]

    DEFAULT_COMMUNITIES = [
        "public","private","community","admin","manager","monitor",
        "snmp","cisco","router","switch","network","default","secret",
        "password","read","write","test","guest","security","internal"
    ]

    def run(self, target=None, session=None, **kwargs):
        try:
            from pysnmp.hlapi import (getCmd, SnmpEngine, CommunityData,
                                      UdpTransportTarget, ContextData,
                                      ObjectType, ObjectIdentity)
        except ImportError:
            return "Missing: pip install pysnmp"

        host = target or input("  Enter target IP: ").strip()
        if not host: return "No target provided."

        custom = input(f"  Wordlist path (or Enter for {len(self.DEFAULT_COMMUNITIES)} built-in): ").strip()
        communities = self.DEFAULT_COMMUNITIES
        if custom and os.path.exists(custom):
            with open(custom) as f:
                communities = [l.strip() for l in f if l.strip()]

        print(f"\n  Brute-forcing SNMP on {host} with {len(communities)} strings...\n")
        found = []

        for community in communities:
            try:
                iterator = getCmd(
                    SnmpEngine(),
                    CommunityData(community, mpModel=0),
                    UdpTransportTarget((host, 161), timeout=2, retries=0),
                    ContextData(),
                    ObjectType(ObjectIdentity("SNMPv2-MIB", "sysDescr", 0))
                )
                errorIndication, errorStatus, _, varBinds = next(iterator)
                if not errorIndication and not errorStatus:
                    desc = str(varBinds[0][1])[:60]
                    found.append((community, desc))
                    print(f"  [FOUND] Community: '{community}' → {desc}")
            except Exception:
                pass

        result = f"\n  Done — {len(found)} valid community string(s) found on {host}"
        if session:
            session["log"].append({"action": f"SNMP brute: {host} → {len(found)} found"})
        return result
