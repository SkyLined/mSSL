import os, ssl, tempfile;

from mSSL import cCertificateAuthority;

def fTestCertificateAuthority():
  for bExistingConfig in (False, True):
    with tempfile.TemporaryDirectory(prefix = "mssl-ca-test-") as sFolderPath:
      if bExistingConfig:
        with open(os.path.join(sFolderPath, "Test CA openssl.conf"), "w") as oFile:
          oFile.write("[req]\ndistinguished_name = dn\n[dn]\n");
      oAuthority = cCertificateAuthority(sFolderPath, "Test");
      oAuthority.foGenerateServersideSSLContextForHost(b"localhost");
      sRootCertificatePath = oAuthority.fsGetRootCertificateFilePath();
      with open(sRootCertificatePath, "rb") as oFile:
        sbRootCertificate = oFile.read();
      assert cCertificateAuthority(sFolderPath, "Test").fsGetRootCertificateFilePath() == sRootCertificatePath;
      with open(sRootCertificatePath, "rb") as oFile:
        assert oFile.read() == sbRootCertificate;

      oServerContext = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);
      oServerContext.load_cert_chain(
        certfile = os.path.join(sFolderPath, "Certificates", "localhost certificate.crt"),
        keyfile = os.path.join(sFolderPath, "Certificates", "localhost private key.key"),
      );
      oClientContext = ssl.create_default_context(cafile = sRootCertificatePath);
      oClientContext.verify_flags |= ssl.VERIFY_X509_STRICT;
      oClientInput, oClientOutput = ssl.MemoryBIO(), ssl.MemoryBIO();
      oServerInput, oServerOutput = ssl.MemoryBIO(), ssl.MemoryBIO();
      oClient = oClientContext.wrap_bio(oClientInput, oClientOutput, server_hostname = "localhost");
      oServer = oServerContext.wrap_bio(oServerInput, oServerOutput, server_side = True);
      bClientDone = bServerDone = False;
      for _ in range(20):
        if not bClientDone:
          try:
            oClient.do_handshake();
            bClientDone = True;
          except ssl.SSLWantReadError:
            pass;
        sbData = oClientOutput.read();
        if sbData:
          oServerInput.write(sbData);
        if not bServerDone:
          try:
            oServer.do_handshake();
            bServerDone = True;
          except ssl.SSLWantReadError:
            pass;
        sbData = oServerOutput.read();
        if sbData:
          oClientInput.write(sbData);
        if bClientDone and bServerDone:
          break;
      assert bClientDone and bServerDone, "TLS handshake did not finish";
