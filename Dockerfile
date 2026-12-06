FROM node:20-alpine AS runner

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev && npm cache clean --force

COPY . .

RUN for i in 1 2 3; do \
      apk upgrade --no-cache libcrypto3 libssl3 && break || \
      (echo "apk upgrade attempt $i failed, retrying..." && sleep 3); \
    done

EXPOSE 3000

CMD ["node", "server.js"]
