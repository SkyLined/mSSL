import importlib, io, os, socket, ssl, tempfile, threading;
from contextlib import redirect_stdout;
from unittest.mock import patch;

from mSSL import cSSLContext, cSSLInvalidSelfSignedCertificateException;
from mSSL.cCertificateAuthority import fExecuteOpenSSL;

def fTestSSLContext():
  oSSLContextModule = importlib.import_module("mSSL.cSSLContext");
  oContext = cSSLContext.foForClientWithHost(b"localhost");
  oHandshakeError = ssl.SSLError(1, "test handshake failure");
  oHandshakeError.reason = "TEST_FAILURE";
  class cFailedHandshakeSocket:
    def do_handshake(oSelf):
      raise oHandshakeError;

    def getpeercert(oSelf):
      return None;

    def close(oSelf):
      pass;

  with patch.object(ssl.SSLContext, "wrap_socket", side_effect = lambda **dxArguments: cFailedHandshakeSocket()):
    for (bDebugOutput, bFailPrinting) in ((True, False), (True, False), (True, True), (False, False)):
      (oClientSocket, oServerSocket) = socket.socketpair();
      oPrintError = RuntimeError("test debug output failure");
      try:
        with patch.object(oSSLContextModule, "gbDebugOutput", bDebugOutput), \
             patch("builtins.print", side_effect = oPrintError if bFailPrinting else None):
          try:
            oContext.foWrapSocket(oClientSocket);
          except (ssl.SSLError, RuntimeError) as oException:
            assert oException is (oPrintError if bFailPrinting else oHandshakeError), oException;
          else:
            raise AssertionError("Expected the handshake to fail");
      finally:
        oClientSocket.close();
        oServerSocket.close();
      assert not oSSLContextModule.goDebugOutputLock.locked(), "Debug output lock was not released";

  with tempfile.TemporaryDirectory(prefix = "mssl-handshake-test-") as sFolderPath:
    sCertificatePath = os.path.join(sFolderPath, "localhost.crt");
    sKeyPath = os.path.join(sFolderPath, "localhost.key");
    sConfigPath = os.path.join(sFolderPath, "openssl.conf");
    with open(sConfigPath, "w") as oConfig:
      oConfig.write("[req]\ndistinguished_name = dn\n[dn]\n");
    fExecuteOpenSSL(
      "req", "-new", "-x509", "-sha256", "-newkey", "rsa:2048", "-nodes", "-days", "2",
      "-keyout", sKeyPath, "-out", sCertificatePath, "-config", sConfigPath, "-subj", "/CN=localhost",
      "-addext", "subjectAltName=DNS:localhost",
    );
    oServerContext = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);
    oServerContext.load_cert_chain(certfile = sCertificatePath, keyfile = sKeyPath);
    aoServerErrors = [];
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as oListener:
      oListener.bind(("127.0.0.1", 0));
      oListener.listen();
      oListener.settimeout(5);
      def fServe():
        try:
          for _ in range(2):
            (oSocket, _) = oListener.accept();
            with oSocket:
              oSocket.settimeout(5);
              try:
                with oServerContext.wrap_socket(oSocket, server_side = True):
                  raise AssertionError("Expected the client to reject the certificate");
              except ssl.SSLError:
                pass;
        except Exception as oException:
          aoServerErrors.append(oException);
      oServerThread = threading.Thread(target = fServe, daemon = True);
      oServerThread.start();
      try:
        oOutput = io.StringIO();
        with redirect_stdout(oOutput):
          for _ in range(2):
            with socket.create_connection(oListener.getsockname(), timeout = 5) as oSocket:
              try:
                oContext.foWrapSocket(oSocket, n0zTimeoutInSeconds = 5);
              except cSSLInvalidSelfSignedCertificateException:
                pass;
              else:
                raise AssertionError("Expected the self-signed certificate to be rejected");
        assert not oOutput.getvalue(), "Unexpected handshake debug output";
      finally:
        oServerThread.join(6);
      assert not oServerThread.is_alive(), "TLS test server did not stop";
      assert not aoServerErrors, aoServerErrors;
