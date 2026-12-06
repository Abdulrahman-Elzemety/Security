FROM nginx:1.27-alpine
RUN apk add --no-cache openssl && rm /etc/nginx/conf.d/default.conf
COPY nginx.conf /etc/nginx/conf.d/securelearn.conf
COPY proxy.inc /etc/nginx/conf.d/proxy.inc
COPY gen-cert.sh /docker-entrypoint.d/10-gen-cert.sh
RUN chmod +x /docker-entrypoint.d/10-gen-cert.sh
