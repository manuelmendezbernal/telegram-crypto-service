FROM node:20-alpine

WORKDIR /app

# Copiar definición de dependencias
COPY package*.json ./

# Instalar solo dependencias de producción
RUN npm install --only=production

# Copiar el resto del código
COPY . .

ENV NODE_ENV=production

# Puerto interno
EXPOSE 3000

CMD ["node", "server.js"]
