FROM busybox:latest AS tools

FROM eclipse-temurin:8-jdk

# Copy busybox for nc (netcat)
COPY --from=tools /bin/busybox /usr/local/bin/busybox
RUN ln -s /usr/local/bin/busybox /usr/local/bin/nc

WORKDIR /opt/exploit

COPY AttackServer.java .
COPY Exploit.java .

RUN javac AttackServer.java Exploit.java

COPY entrypoint.sh .
RUN chmod +x entrypoint.sh

EXPOSE 1389 8888 9999

ENTRYPOINT ["/opt/exploit/entrypoint.sh"]
