// Dynamic Apple .mobileconfig Generator for macOS, iOS & iPadOS
// Configures native system-wide encrypted DNS-over-HTTPS (DoH) pointing to QuickAD.

function escapeXml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function deterministicUuid(seed) {
  // Simple deterministic UUIDv4-formatted string derived from hostname
  let h1 = 0xdeadbeef ^ seed.length;
  let h2 = 0x41c6ce57 ^ seed.length;
  for (let i = 0; i < seed.length; i++) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  const hex = (n) => (n >>> 0).toString(16).padStart(8, "0");
  const raw = hex(h1) + hex(h2) + hex(h1 ^ 0xa5a5a5a5) + hex(h2 ^ 0x5a5a5a5a);
  return `${raw.slice(0, 8)}-${raw.slice(8, 12)}-4${raw.slice(13, 16)}-a${raw.slice(17, 20)}-${raw.slice(20, 32)}`.toUpperCase();
}

/**
 * Generate a macOS/iOS .mobileconfig profile for QuickAD DoH.
 * @param {string} origin e.g. "https://quickad.your-user.workers.dev"
 * @returns {string} XML plist
 */
export function generateAppleMobileConfig(origin) {
  const cleanOrigin = origin.replace(/\/+$/, "");
  const dohUrl = `${cleanOrigin}/dns-query`;
  const host = new URL(cleanOrigin).hostname;
  const profileUuid = deterministicUuid(`quickad-profile-${host}`);
  const payloadUuid = deterministicUuid(`quickad-dns-${host}`);

  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key>
        <string>HTTPS</string>
        <key>ServerURL</key>
        <string>${escapeXml(dohUrl)}</string>
      </dict>
      <key>OnDemandRules</key>
      <array>
        <dict>
          <key>Action</key>
          <string>EvaluateConnection</string>
          <key>ActionParameters</key>
          <array>
            <dict>
              <key>DomainAction</key>
              <string>NeverConnect</string>
              <key>Domains</key>
              <array>
                <string>captive.apple.com</string>
                <string>netcts.cdn-apple.com</string>
                <string>connectivitycheck.gstatic.com</string>
                <string>msftconnecttest.com</string>
                <string>www.msftncsi.com</string>
                <string>detectportal.firefox.com</string>
                <string>3gppnetwork.org</string>
                <string>pub.3gppnetwork.org</string>
                <string>mask.icloud.com</string>
                <string>mask-h2.icloud.com</string>
                <string>local</string>
                <string>lan</string>
                <string>home.arpa</string>
                <string>internal</string>
                <string>localhost</string>
                <string>10.in-addr.arpa</string>
                <string>168.192.in-addr.arpa</string>
                <string>16.172.in-addr.arpa</string>
                <string>17.172.in-addr.arpa</string>
                <string>18.172.in-addr.arpa</string>
                <string>19.172.in-addr.arpa</string>
                <string>20.172.in-addr.arpa</string>
                <string>21.172.in-addr.arpa</string>
                <string>22.172.in-addr.arpa</string>
                <string>23.172.in-addr.arpa</string>
                <string>24.172.in-addr.arpa</string>
                <string>25.172.in-addr.arpa</string>
                <string>26.172.in-addr.arpa</string>
                <string>27.172.in-addr.arpa</string>
                <string>28.172.in-addr.arpa</string>
                <string>29.172.in-addr.arpa</string>
                <string>30.172.in-addr.arpa</string>
                <string>31.172.in-addr.arpa</string>
                <string>254.169.in-addr.arpa</string>
                <string>d.f.ip6.arpa</string>
                <string>8.e.f.ip6.arpa</string>
                <string>9.e.f.ip6.arpa</string>
                <string>a.e.f.ip6.arpa</string>
                <string>b.e.f.ip6.arpa</string>
              </array>
            </dict>
          </array>
        </dict>
        <dict>
          <key>Action</key>
          <string>Connect</string>
        </dict>
      </array>
      <key>PayloadDescription</key>
      <string>QuickAD Encrypted DNS-over-HTTPS (Edge Ad-Blocker + Deep CNAME Inspection)</string>
      <key>PayloadDisplayName</key>
      <string>QuickAD Encrypted DNS</string>
      <key>PayloadIdentifier</key>
      <string>dev.quickad.dns.${escapeXml(host)}</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>${payloadUuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Installs QuickAD encrypted DNS-over-HTTPS across Wi-Fi and Cellular on macOS, iOS, and iPadOS. Excludes captive portals, local LAN zones, VoWiFi, and iCloud Private Relay.</string>
  <key>PayloadDisplayName</key>
  <string>QuickAD — Edge Ad-Blocker (${escapeXml(host)})</string>
  <key>PayloadIdentifier</key>
  <string>dev.quickad.profile.${escapeXml(host)}</string>
  <key>PayloadOrganization</key>
  <string>QuickAD Open Source</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadScope</key>
  <string>System</string>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>${profileUuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`;
}
