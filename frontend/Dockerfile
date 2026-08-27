FROM node:20-slim AS build
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
ARG VITE_API_BASE=http://localhost:8000
ARG VITE_DEFAULT_TARGET_URL=http://localhost:9000/chat
ENV VITE_API_BASE=$VITE_API_BASE
ENV VITE_DEFAULT_TARGET_URL=$VITE_DEFAULT_TARGET_URL
RUN npm run build

FROM nginx:alpine
COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
