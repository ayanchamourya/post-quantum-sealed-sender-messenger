import "dart:async";
import "dart:convert";
import "dart:io";
import "dart:math";
import "dart:typed_data";

import "package:cryptography/cryptography.dart" hide PublicKey;
import "package:libsignal/libsignal.dart";

const baseUrl = "http://127.0.0.1:8080";
const wsUrl = "ws://127.0.0.1:8080/v1/ws";

const int msgTypeSignal = 0x02;
const int msgTypePreKey = 0x03;

Uint8List utf8Bytes(String s) => Uint8List.fromList(utf8.encode(s));

class MmmClient {
  MmmClient(this.stateFile);
  final File stateFile;
  final HttpClient http = HttpClient()..idleTimeout = Duration.zero;
  final Ed25519 ed25519 = Ed25519();

  late String username;
  late String phone;
  late String userId;
  late String deviceId;
  late String token;
  late SimpleKeyPair authKeyPair;
  late int registrationId;

  late IdentityKeyPair identity;
  final InMemorySessionStore sessions = InMemorySessionStore();
  late InMemoryIdentityKeyStore identities;
  final InMemoryPreKeyStore preKeys = InMemoryPreKeyStore();
  final InMemorySignedPreKeyStore signedKeys = InMemorySignedPreKeyStore();
  final InMemoryKyberPreKeyStore kyberKeys = InMemoryKyberPreKeyStore();

  final Map<String, ProtocolAddress> peerAddresses = {};
  final Map<String, String> knownPeerIdentities = {};
  final List<int> activePreKeyIds = [];
  final List<int> activeSignedPreKeyIds = [1];
  final List<int> activeKyberPreKeyIds = [1];

  ProtocolAddress get localAddr => ProtocolAddress(name: deviceId, deviceId: 1);

  SessionBuilder builderFor(ProtocolAddress remote) => SessionBuilder(
        localAddress: localAddr,
        sessionStore: sessions,
        identityKeyStore: identities,
      );

  SessionCipher cipherFor(ProtocolAddress remote) => SessionCipher(
        localAddress: localAddr,
        sessionStore: sessions,
        identityKeyStore: identities,
        preKeyStore: preKeys,
        signedPreKeyStore: signedKeys,
        kyberPreKeyStore: kyberKeys,
      );

  SealedSenderCipher get sealedCipher => SealedSenderCipher(
        localAddress: localAddr,
        sessionStore: sessions,
        identityKeyStore: identities,
        preKeyStore: preKeys,
        signedPreKeyStore: signedKeys,
        kyberPreKeyStore: kyberKeys,
      );

  // Deterministic server trust-root & intermediate keypairs for Phase 4b verification
  static final PrivateKey _trustRootPriv = PrivateKey.deserialize(
    bytes: Uint8List.fromList(List<int>.generate(32, (i) => (i * 7 + 11) & 0xff)),
  );
  static final PrivateKey _serverPriv = PrivateKey.deserialize(
    bytes: Uint8List.fromList(List<int>.generate(32, (i) => (i * 13 + 29) & 0xff)),
  );
  static Uint8List get serverTrustRootPub => _trustRootPriv.getPublicKey().serialize();

  Uint8List mintSenderCertificate() {
    final serverCert = createServerCertificate(
      keyId: 1,
      serverPublicKey: _serverPriv.getPublicKey().serialize(),
      trustRootPrivateKey: _trustRootPriv.serialize(),
    );
    final expMs = DateTime.now().add(const Duration(days: 7)).millisecondsSinceEpoch;
    return createSenderCertificate(
      senderUuid: deviceId,
      senderDeviceId: 1,
      senderIdentityKey: identity.publicKey,
      expiration: BigInt.from(expMs),
      serverCertificate: serverCert,
      serverPrivateKey: _serverPriv.serialize(),
    );
  }

  Future<Map<String, dynamic>> postJson(String path, Map<String, dynamic> body,
      {String? bearer}) async {
    final req = await http.postUrl(Uri.parse("$baseUrl$path"));
    req.headers.contentType = ContentType.json;
    if (bearer != null) req.headers.set("Authorization", "Bearer $bearer");
    req.write(jsonEncode(body));
    final res = await req.close();
    final text = await utf8.decodeStream(res);
    if (res.statusCode >= 300) {
      throw HttpException("POST $path -> ${res.statusCode}: $text");
    }
    return jsonDecode(text) as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> getJson(String path, {String? bearer}) async {
    final req = await http.getUrl(Uri.parse("$baseUrl$path"));
    if (bearer != null) req.headers.set("Authorization", "Bearer $bearer");
    final res = await req.close();
    final text = await utf8.decodeStream(res);
    if (res.statusCode >= 300) {
      throw HttpException("GET $path -> ${res.statusCode}: $text");
    }
    return jsonDecode(text) as Map<String, dynamic>;
  }

  Future<void> requestOtp(String phoneNumber) async {
    await postJson("/v1/otp/request", {"phone": phoneNumber});
    stdout.writeln("OTP requested for $phoneNumber (check Go server logs in Tab 1).");
  }

  Future<void> register(String uname, String phoneNumber, String otpCode) async {
    username = uname;
    phone = phoneNumber;
    registrationId = Random.secure().nextInt(16380) + 1;
    authKeyPair = await ed25519.newKeyPair();
    final authPub = await authKeyPair.extractPublicKey();

    identity = IdentityKeyPair.generate();
    identities = InMemoryIdentityKeyStore(identity, registrationId);

    final ts = BigInt.from(DateTime.now().millisecondsSinceEpoch);

    final spkPriv = PrivateKey.generate();
    final spkPub = spkPriv.getPublicKey();
    final spkSig = identity.sign(message: spkPub.serialize().toList());
    await signedKeys.storeSignedPreKey(
      1,
      SignedPreKeyRecord(
        id: 1,
        publicKey: spkPub,
        privateKey: spkPriv,
        signature: spkSig.toList(),
        timestamp: ts,
      ),
    );

    final kyberPair = KyberKeyPair.generate();
    final kyberPub = kyberPair.getPublicKey();
    final kyberSig = identity.sign(message: kyberPub.serialize().toList());
    await kyberKeys.storeKyberPreKey(
      1,
      KyberPreKeyRecord.create(
        id: 1,
        keyPair: kyberPair,
        signature: kyberSig.toList(),
        timestamp: ts,
      ),
    );

    final otps = <Map<String, dynamic>>[];
    activePreKeyIds.clear();
    for (var id = 1; id <= 10; id++) {
      final priv = PrivateKey.generate();
      final pub = priv.getPublicKey();
      await preKeys.storePreKey(
        id,
        PreKeyRecord(id: id, publicKey: pub, privateKey: priv),
      );
      activePreKeyIds.add(id);
      otps.add({"id": id, "public": base64Encode(pub.serialize())});
    }

    final resp = await postJson("/v1/register", {
      "phone": phone,
      "code": otpCode,
      "username": username,
      "device": {
        "auth_public_key": base64Encode(authPub.bytes),
        "identity_key": base64Encode(identity.publicKey),
        "signed_pre_key": {
          "id": 1,
          "public": base64Encode(spkPub.serialize()),
          "signature": base64Encode(spkSig),
        },
        "kyber_pre_key": {
          "id": 1,
          "public": base64Encode(kyberPub.serialize()),
          "signature": base64Encode(kyberSig),
        },
        "one_time_pre_keys": otps,
      },
    });

    userId = resp["user_id"] as String;
    deviceId = resp["device_id"] as String;
    token = resp["token"] as String;

    await saveState();
    stdout.writeln("Registered @$username -> device_id=$deviceId");
  }

  Future<void> saveState() async {
    final seed = await authKeyPair.extractPrivateKeyBytes();
    final preKeyMap = <String, String>{};
    for (final id in activePreKeyIds) {
      final rec = await preKeys.loadPreKey(id);
      if (rec != null) preKeyMap["$id"] = base64Encode(rec.serialize());
    }
    final signedPreKeyMap = <String, String>{};
    for (final id in activeSignedPreKeyIds) {
      final rec = await signedKeys.loadSignedPreKey(id);
      if (rec != null) signedPreKeyMap["$id"] = base64Encode(rec.serialize());
    }
    final kyberPreKeyMap = <String, String>{};
    for (final id in activeKyberPreKeyIds) {
      final rec = await kyberKeys.loadKyberPreKey(id);
      if (rec != null) kyberPreKeyMap["$id"] = base64Encode(rec.serialize());
    }
    final sessionMap = <String, String>{};
    for (final entry in peerAddresses.entries) {
      final rec = await sessions.loadSession(entry.value);
      if (rec != null) sessionMap[entry.key] = base64Encode(rec.serialize());
    }
    await stateFile.writeAsString(jsonEncode({
      "username": username,
      "phone": phone,
      "user_id": userId,
      "device_id": deviceId,
      "token": token,
      "auth_seed": base64Encode(seed),
      "registration_id": registrationId,
      "identity_key_pair": base64Encode(identity.serialize()),
      "pre_keys": preKeyMap,
      "signed_pre_keys": signedPreKeyMap,
      "kyber_pre_keys": kyberPreKeyMap,
      "sessions": sessionMap,
      "peer_identities": knownPeerIdentities,
    }));
  }

  Future<void> restoreAndLogin() async {
    final data = jsonDecode(await stateFile.readAsString()) as Map<String, dynamic>;
    username = data["username"] as String;
    phone = data["phone"] as String;
    userId = data["user_id"] as String;
    deviceId = data["device_id"] as String;
    registrationId = data["registration_id"] as int;

    final seed = base64Decode(data["auth_seed"] as String);
    authKeyPair = await Ed25519().newKeyPairFromSeed(seed);

    identity = IdentityKeyPair.deserialize(
      bytes: base64Decode(data["identity_key_pair"] as String),
    );
    identities = InMemoryIdentityKeyStore(identity, registrationId);

    activePreKeyIds.clear();
    final preKeyMap = (data["pre_keys"] as Map<String, dynamic>? ?? {});
    for (final e in preKeyMap.entries) {
      final id = int.parse(e.key);
      activePreKeyIds.add(id);
      await preKeys.storePreKey(
        id,
        PreKeyRecord.deserialize(bytes: base64Decode(e.value as String)),
      );
    }

    activeSignedPreKeyIds.clear();
    final spkMap = (data["signed_pre_keys"] as Map<String, dynamic>? ?? {});
    for (final e in spkMap.entries) {
      final id = int.parse(e.key);
      activeSignedPreKeyIds.add(id);
      await signedKeys.storeSignedPreKey(
        id,
        SignedPreKeyRecord.deserialize(bytes: base64Decode(e.value as String)),
      );
    }

    activeKyberPreKeyIds.clear();
    final kpkMap = (data["kyber_pre_keys"] as Map<String, dynamic>? ?? {});
    for (final e in kpkMap.entries) {
      final id = int.parse(e.key);
      activeKyberPreKeyIds.add(id);
      await kyberKeys.storeKyberPreKey(
        id,
        KyberPreKeyRecord.deserialize(bytes: base64Decode(e.value as String)),
      );
    }

    peerAddresses.clear();
    final sessionMap = (data["sessions"] as Map<String, dynamic>? ?? {});
    for (final e in sessionMap.entries) {
      final addr = ProtocolAddress(name: e.key, deviceId: 1);
      peerAddresses[e.key] = addr;
      await sessions.storeSession(
        addr,
        SessionRecord.deserialize(bytes: base64Decode(e.value as String)),
      );
    }

    knownPeerIdentities.clear();
    final peerIdMap = (data["peer_identities"] as Map<String, dynamic>? ?? {});
    for (final e in peerIdMap.entries) {
      final pubB64 = e.value as String;
      knownPeerIdentities[e.key] = pubB64;
      final addr = ProtocolAddress(name: e.key, deviceId: 1);
      peerAddresses.putIfAbsent(e.key, () => addr);
      await identities.saveIdentity(
        addr,
        PublicKey.deserialize(bytes: base64Decode(pubB64)),
      );
    }

    final chal = await postJson("/v1/auth/challenge", {"device_id": deviceId});
    final nonce = base64Decode(chal["nonce"] as String);
    final payload = <int>[...utf8.encode("mmm-auth-v1|$deviceId|"), ...nonce];
    final sig = await Ed25519().sign(payload, keyPair: authKeyPair);
    final ver = await postJson("/v1/auth/verify", {
      "device_id": deviceId,
      "signature": base64Encode(sig.bytes),
    });
    token = ver["token"] as String;
    await saveState();
    stdout.writeln("Restored @$username from ${stateFile.path} -> device_id=$deviceId (${peerAddresses.length} saved session(s))");
  }

  Future<ProtocolAddress> ensureSession(String targetUsername) async {
    final res = await getJson("/v1/keys/$targetUsername", bearer: token);
    final devices = res["devices"] as List<dynamic>;
    if (devices.isEmpty) throw StateError("No devices for $targetUsername");

    final d = devices.first as Map<String, dynamic>;
    final remoteDeviceId = d["device_id"] as String;
    final existing = peerAddresses[remoteDeviceId];
    if (existing != null) return existing;

    final remoteAddr = ProtocolAddress(name: remoteDeviceId, deviceId: 1);
    final spk = d["signed_pre_key"] as Map<String, dynamic>;
    final kpk = d["kyber_pre_key"] as Map<String, dynamic>;
    final otp = d["one_time_pre_key"] as Map<String, dynamic>?;

    final bundle = PreKeyBundle(
      registrationId: 1,
      deviceId: 1,
      preKeyId: otp != null ? otp["id"] as int : null,
      preKeyPublic: otp != null ? base64Decode(otp["public"] as String) : null,
      signedPreKeyId: spk["id"] as int,
      signedPreKeyPublic: base64Decode(spk["public"] as String),
      signedPreKeySignature: base64Decode(spk["signature"] as String),
      identityKey: base64Decode(d["identity_key"] as String),
      kyberPreKeyId: kpk["id"] as int,
      kyberPreKeyPublic: base64Decode(kpk["public"] as String),
      kyberPreKeySignature: base64Decode(kpk["signature"] as String),
    );

    await builderFor(remoteAddr).processPreKeyBundle(remoteAddr, bundle);
    peerAddresses[remoteDeviceId] = remoteAddr;
    knownPeerIdentities[remoteDeviceId] = d["identity_key"] as String;
    await saveState();
    stdout.writeln("PQXDH session established with @$targetUsername ($remoteDeviceId)");
    return remoteAddr;
  }

  Future<Uint8List> encryptFor(ProtocolAddress remote, String plaintext) async {
    final msg = await cipherFor(remote).encrypt(remote, utf8Bytes(plaintext));
    final tag = msg.isPreKeyMessage ? msgTypePreKey : msgTypeSignal;
    return Uint8List.fromList([tag, ...msg.ciphertext]);
  }

  Future<String> decryptFrom(String fromDeviceId, Uint8List wireBytes) async {
    final remote = peerAddresses.putIfAbsent(
      fromDeviceId,
      () => ProtocolAddress(name: fromDeviceId, deviceId: 1),
    );
    final msg = CiphertextMessage.fromRaw(
      messageType: wireBytes[0],
      ciphertext: wireBytes.sublist(1),
    );
    final plainBytes = await cipherFor(remote).decrypt(remote, msg);
    return utf8.decode(plainBytes);
  }

  Future<void> startChatLoop() async {
    final ws = await WebSocket.connect(
      wsUrl,
      headers: {"Authorization": "Bearer $token"},
    );
    stdout.writeln("WebSocket connected as @$username ($deviceId)");
    stdout.writeln("Type:  @recipient your message here   (or quit to exit)");

    ws.listen((raw) async {
      final frame = jsonDecode(raw as String) as Map<String, dynamic>;
      final type = frame["type"] as String?;
      if (type == "sealed_message") {
        final qid = frame["id"] as int;
        final ct = base64Decode(frame["ciphertext"] as String);
        try {
          final res = await sealedCipher.decrypt(
            ciphertext: ct,
            trustRoot: serverTrustRootPub,
            timestamp: DateTime.now().millisecondsSinceEpoch,
          );
          final senderUuid = res.senderAddress.name();
          peerAddresses.putIfAbsent(
            senderUuid,
            () => ProtocolAddress(name: senderUuid, deviceId: res.senderAddress.deviceId()),
          );
          await saveState();
            stdout.writeln("\n[SEALED E2EE from $senderUuid]: ${utf8.decode(res.plaintext)}");
        } catch (e) {
          stderr.writeln("\nSealed decrypt failed: $e");
        }
        ws.add(jsonEncode({"type": "ack", "ids": [qid]}));
      } else if (type == "message") {
        final qid = frame["id"] as int;
        final fromDev = frame["from_device"] as String;
        final ct = base64Decode(frame["ciphertext"] as String);
        try {
          final text = await decryptFrom(fromDev, ct);
          stdout.writeln("\n[E2EE from $fromDev]: $text");
        } catch (e) {
          stderr.writeln("\n[DECRYPT ERROR from $fromDev]: $e");
        }
        ws.add(jsonEncode({
          "type": "ack",
          "ids": [qid],
        }));
      } else if (type == "sent") {
        if (frame["status"] != "queued") {
          stderr.writeln("[SERVER SEND ERROR]: ${frame["error"]}");
        }
      }
    }, onError: (e) => stderr.writeln("WS error: $e"));

    await for (final line in stdin.transform(utf8.decoder).transform(const LineSplitter())) {
      final trimmed = line.trim();
      if (trimmed == "quit") break;
      if (!trimmed.startsWith("@") || !trimmed.contains(" ")) {
        stdout.writeln("Usage: @username message");
        continue;
      }
      final spaceIdx = trimmed.indexOf(" ");
      final targetUser = trimmed.substring(1, spaceIdx);
      final body = trimmed.substring(spaceIdx + 1);

      try {
        final remoteAddr = await ensureSession(targetUser);
        final sealedBytes = await sealedCipher.encrypt(
          recipientAddress: remoteAddr,
          plaintext: utf8Bytes(body),
          senderCertificate: mintSenderCertificate(),
        );
        // Unauthenticated POST: NO Authorization header sent to relay
        await postJson("/v1/messages/sealed", {
          "to_device": remoteAddr.name(),
          "ciphertext": base64Encode(sealedBytes),
        });
        await saveState();
      } catch (e) {
        stderr.writeln("Sealed send failed: $e");
      }
    }

    await ws.close();
    http.close();
  }
}

Future<void> main(List<String> args) async {
  if (args.length < 3) {
    stderr.writeln("Usage: client username phone_e164 state_json_path");
    exit(1);
  }
  await LibSignal.init();
  final uname = args[0];
  final phone = args[1];
  final client = MmmClient(File(args[2]));

  if (client.stateFile.existsSync()) {
    await client.restoreAndLogin();
  } else {
    await client.requestOtp(phone);
    stdout.write("Enter 6-digit OTP from server logs: ");
    final otp = stdin.readLineSync()?.trim() ?? "";
    await client.register(uname, phone, otp);
  }
  await client.startChatLoop();
}
