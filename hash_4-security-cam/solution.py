# Challenge: "security-cam" -- cracking RTSP HTTP Digest auth from a pcap
#
# RECON (the screenshot hint)
#   The camera speaks RTSP on a NON-STANDARD port (50002). Wireshark/tshark
#   won't dissect it until told to: decode tcp.port==50002 as RTSP.
#       tshark -r security-cam.pcapng -d tcp.port==50002,rtsp -O rtsp
#
# THE AUTH SCHEME: HTTP DIGEST (RFC 2617), MD5
#   RTSP (like HTTP) uses Digest auth, so the password is NEVER sent. The
#   server sends a challenge and the client proves knowledge of the password
#   with an MD5 hash. The capture shows the whole handshake:
#       Server 401:  WWW-Authenticate: Digest realm="PythonRTSP",
#                    nonce="4874a055...a38c", algorithm=MD5
#       Client:      Authorization: Digest username="user", realm=...,
#                    nonce=..., uri="rtsp://.../video",
#                    response="b3539154c5b784bba2c47a1a6c7c4ab0"
#   No "qop" is present, so it's the simple RFC 2069 construction:
#       HA1      = MD5(username : realm : password)
#       HA2      = MD5(method : uri)
#       response = MD5(HA1 : nonce : HA2)
#   Everything except the password is known, so this is an OFFLINE dictionary
#   attack: hash each candidate the same way and match the captured response.
#   (Offline = no network, no lockout, no rate limit -- try millions/sec.)
#
# WHY IT FALLS: a weak password + a fast hash
#   Digest's security rests entirely on the password's entropy. MD5 is fast and
#   unsalted-ish (the nonce doesn't stop precomputation per-capture), so a
#   human-memorable password in rockyou is cracked in seconds.
#
# TAKEAWAY
#   - A challenge-response scheme hides the password on the wire but not from an
#     offline guesser once you capture the handshake. Use strong passwords.
#   - Use RTSPS/TLS so the handshake can't be sniffed at all, and a slow salted
#     KDF server-side rather than raw MD5.
#
# BONUS -- "seeing into the facility": the pcap also carries the H.264 video as
#   interleaved RTP inside the RTSP/TCP stream. Reconstruct it by parsing the
#   RFC 2326 '$'-framing, depacketizing H.264 (FU-A/STAP-A), prepending the
#   SPS/PPS from the SDP sprop-parameter-sets, and decoding with ffmpeg. The
#   feed shows a park -- that's the camera's view.

import hashlib

# --- values lifted from the captured Digest handshake ---
username = "user"
realm    = "PythonRTSP"
nonce    = "4874a055c3f4390506d99e6c51a9e3e360cbef8a62abd7079e11faddcb70a38c"
method   = "DESCRIBE"
uri      = "rtsp://cns-test.idlab.uantwerpen.be:50002/video"
target   = "b3539154c5b784bba2c47a1a6c7c4ab0"   # the client's "response"

def md5(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()

# HA2 is password-independent -> compute once, outside the loop.
HA2 = md5(f"{method}:{uri}")

with open("rockyou.txt", "rb") as f:
    for raw in f:
        try:
            pw = raw.rstrip(b"\n").decode()
        except UnicodeDecodeError:
            continue
        HA1 = md5(f"{username}:{realm}:{pw}")
        if md5(f"{HA1}:{nonce}:{HA2}") == target:
            print("password:", pw)
            break
    else:
        print("not found")
