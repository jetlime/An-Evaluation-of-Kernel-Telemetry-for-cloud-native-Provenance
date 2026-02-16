# Use an official base image with gcc pre-installed
FROM ubuntu:24.04
# ENV https_proxy=http://proxy.rd.francetelecom.fr:8080/
# ENV http_proxy=http://proxy.rd.francetelecom.fr:8080/
# Set the working directory
WORKDIR /usr/src/app
RUN apt update && apt install -y gcc
# Copy the C source file into the container
COPY postmark.c .
COPY shbm.sh .

# Compile the C source file and install to /usr/bin so it's in PATH
# (not overwritten when volume is mounted)
RUN gcc -fcommon -fpermissive -w postmark.c -o postmark && \
    cp postmark /usr/bin/postmark && \
    cp shbm.sh /usr/bin/shbm.sh && \
    chmod +x /usr/bin/shbm.sh