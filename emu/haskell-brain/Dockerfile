FROM haskell:9.6-slim
WORKDIR /app
COPY src ./src
RUN ghc -O2 -o /usr/local/bin/volscope-emu-brain src/Main.hs
CMD ["volscope-emu-brain"]
