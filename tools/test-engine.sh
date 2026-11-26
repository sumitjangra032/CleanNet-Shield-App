#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
kotlinc app/src/main/java/com/cleannet/shield/filter/DomainFilter.kt \
  app/src/main/java/com/cleannet/shield/filter/EncryptedDnsPolicy.kt \
  app/src/main/java/com/cleannet/shield/network/DnsCodec.kt \
  app/src/main/java/com/cleannet/shield/network/IpUdpPackets.kt \
  app/src/main/java/com/cleannet/shield/ProtectionPolicy.kt \
  tools/EngineSmokeTest.kt tools/NetworkHardeningSmoke.kt -include-runtime -d /tmp/cleannet-engine-smoke.jar
java -jar /tmp/cleannet-engine-smoke.jar
