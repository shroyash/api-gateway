# Use official OpenJDK 17 image
FROM eclipse-temurin:21-jdk-jammy

# Set working directory
WORKDIR /app

# Copy Maven built JAR into container
COPY target/api-gateway-0.0.1-SNAPSHOT.jar app.jar

# Expose port
EXPOSE 8001 5005

# Run the JAR with remote debugging enabled
ENTRYPOINT ["java","-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005","-jar","app.jar"]
