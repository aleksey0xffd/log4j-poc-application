FROM eclipse-temurin:8-jdk AS build
WORKDIR /app

COPY libs/ libs/
COPY src/ src/

# Compile with javac using the pre-downloaded Log4j jars
RUN mkdir -p out && \
    javac -cp "libs/*" -d out \
        src/main/java/com/demo/vuln/VulnerableApp.java

# Create a fat jar: merge log4j classes + app classes
RUN mkdir -p build && \
    cd build && \
    jar xf /app/libs/log4j-core-2.14.1.jar && \
    jar xf /app/libs/log4j-api-2.14.1.jar && \
    cp -r /app/out/* . && \
    mkdir -p META-INF && \
    echo "Main-Class: com.demo.vuln.VulnerableApp" > META-INF/MANIFEST.MF && \
    cp -r /app/src/main/resources/* . 2>/dev/null || true && \
    jar cfm /app/app.jar META-INF/MANIFEST.MF .

FROM eclipse-temurin:8-jre
WORKDIR /app
COPY --from=build /app/app.jar app.jar
EXPOSE 8080
CMD ["java", \
     "-Dcom.sun.jndi.ldap.object.trustURLCodebase=true", \
     "-jar", "app.jar"]
