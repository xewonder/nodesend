FROM node:20-alpine

WORKDIR /app

COPY package*.json ./

RUN npm install --omit=dev

COPY bridge.js ./
# Clubs is a directory of small modules that bridge.js requires. Without this line the image builds
# and then dies at startup on `Cannot find module './clubs'`, so the copy is part of the feature,
# not an optimisation. Nothing else about the build or the startup command changes.
COPY clubs/ ./clubs/
# The same rule applies to the player gateway, and the same failure mode would: `bridge.js` requires
# ./ncb/gateway at boot, so an image without this line starts, is healthy in Coolify's eyes for the
# length of a container restart, and then crash-loops on `Cannot find module`. Adding a directory to
# a Node image is not a runtime change — nothing in the gateway is consulted unless bridge.js loads it.
COPY ncb/ ./ncb/
# Tournaments follows the identical rule and would have the identical failure mode without it:
# bridge.js requires ./tournaments at boot, so an image missing this directory builds green, answers a
# health check for the length of a container restart, and then crash-loops on `Cannot find module`.
COPY tournaments/ ./tournaments/
# Games follows the identical rule and would fail the identical way without it: bridge.js requires
# ./games at boot, so an image missing this directory builds green, answers a health check for the length
# of a container restart, and then crash-loops on `Cannot find module`.
COPY games/ ./games/
# The personal library follows the identical rule this file states three times: bridge.js requires
# ./personal at boot, so an image missing this directory builds green, passes a restart-length health
# check, and then crash-loops on `Cannot find module './personal'`. The copy is part of the feature.
COPY personal/ ./personal/
# Bidding follows the identical rule, and the failure mode is identical: bridge.js requires ./bidding at
# boot (the mount is built unconditionally so an unconfigured store answers a named 503 rather than a
# 404), so an image without this directory builds green, answers a health check for the length of a
# container restart, and then crash-loops on `Cannot find module './bidding'`. The require closure of
# ./bidding is exactly the eight files in this directory, all of which are needed: index.js pulls
# biddingSchema, biddingNcbStore, biddingContentService and biddingAuthorization, and those pull
# biddingSelection, biddingTimestamp and biddingPreflight. Verified transitively, not by directory
# listing — see reports/h22-cycle/check-image-closure.mjs on the coordinator's copy.
COPY bidding/ ./bidding/

ENV PORT=3001

EXPOSE 3001

CMD ["npm", "start"]
