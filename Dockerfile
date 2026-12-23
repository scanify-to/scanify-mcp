# Hosted Scanify MCP server (Streamable HTTP). Railway: Root Directory = scanify-mcp.
# Needs SCANIFY_API_KEY (partner key) for the free tier and sign-in; without it
# the server still serves callers who bring their own key. See HOSTING.md.
FROM node:20-slim
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY src ./src
USER node
EXPOSE 3002
CMD ["node", "src/http.js"]
