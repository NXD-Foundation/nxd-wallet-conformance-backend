FROM node:20 AS app

# Set the working directory in the container
WORKDIR /usr/src/app

# Copy package.json and package-lock.json into the working directory
COPY package*.json ./

# Install dependencies deterministically and faster in CI/container builds
RUN npm ci --no-audit --no-fund

# Copy the rest of your application's code into the working directory
COPY . .

# Make port 3000 available to the world outside this container
EXPOSE 3000

# Define the command to run your app
CMD [ "node", "server.js" ]

# Opt-in only. This image contains an extractable sandbox signing key.
FROM app AS webuild-test
ENV TRUST_WRPAC_KEY_PATH=/opt/rfc-issuer/wrpac.key
RUN --mount=type=secret,id=wrpac,required=true \
    install -D -m 0600 /run/secrets/wrpac "$TRUST_WRPAC_KEY_PATH" && \
    node --input-type=module -e 'import {loadTrustFrameworkVerifierMaterial} from "./utils/cryptoUtils.js"; loadTrustFrameworkVerifierMaterial()'

# Standard images use externally mounted key material.
FROM app AS runtime
