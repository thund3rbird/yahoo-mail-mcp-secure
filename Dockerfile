FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts
COPY server.js ./
COPY src ./src
USER node
ENV NODE_ENV=production TRANSPORT_MODE=stdio
EXPOSE 3000
CMD ["node", "server.js"]
