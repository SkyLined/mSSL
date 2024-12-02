import socket, ssl, time;

try: # mDebugOutput use is Optional
  from mDebugOutput import ShowDebugOutput, fShowDebugOutput;
except ModuleNotFoundError as oException:
  if oException.args[0] != "No module named 'mDebugOutput'":
    raise;
  ShowDebugOutput = lambda fx: fx; # NOP
  fShowDebugOutput = lambda x, s0 = None: x; # NOP

from mNotProvided import \
    fAssertTypes, \
    fxGetFirstProvidedValue, \
    zNotProvided;
from .mExceptions import \
    cSSLInvalidCertificateChainException, \
    cSSLInvalidCertificateException, \
    cSSLInvalidCertificateExpiredException, \
    cSSLInvalidCertificateRevocationListNotAvailableException, \
    cSSLInvalidHostForCertificateException, \
    cSSLInvalidSelfSignedCertificateException, \
    cSSLInvalidSelfSignedCertificateInChainException, \
    cSSLSecureHandshakeException, \
    cSSLSecureTimeoutException, \
    cSSLUnknownCertificateAuthorityException, \
    cSSLWrapSocketException;

from .fasGetCertificateSubjectNames import fasGetCertificateSubjectNames;
from .fasGetCertificateChainIssuerNames import fasGetCertificateChainIssuerNames;

gbDebugOutput = False;

class cSSLContext(object):
  n0DefaultSecureTimeoutInSeconds = 5;
  
  @classmethod
  def foForServerWithHostAndCertificateFilePath(cClass,
    sbHost,
    sCertificateFilePath,
  ):
    fAssertTypes({
      "sbHost": (sbHost, bytes),
      "sCertificateFilePath": (sCertificateFilePath, str),
    });
    # Server side with everything in one file
    oPythonSSLContextWithoutCheckHost = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);
    try:
      oPythonSSLContextWithoutCheckHost.load_cert_chain(certfile = sCertificateFilePath);
    except FileNotFoundError as oException:
      raise FileNotFoundError(oException.args[0], "Certificate file %s not found!" % (repr(sCertificateFilePath),), *oException.args[2:]);
    return cClass(
      sbHost = sbHost,
      o0PythonSSLContextWithCheckHost = None,
      oPythonSSLContextWithoutCheckHost = oPythonSSLContextWithoutCheckHost,
      bServerSide = True,
    );
  
  @classmethod
  def foForServerWithHostAndKeyAndCertificateFilePath(cClass,
    sbHost,
    sKeyFilePath,
    sCertificateFilePath,
  ):
    fAssertTypes({
      "sbHost": (sbHost, bytes),
      "sKeyFilePath": (sKeyFilePath, str),
      "sCertificateFilePath": (sCertificateFilePath, str),
    });
    # Server side with certificate and private key in separate files
    oPythonSSLContextWithoutCheckHost = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);
    try:
      oPythonSSLContextWithoutCheckHost.load_cert_chain(keyfile = sKeyFilePath, certfile = sCertificateFilePath);
    except FileNotFoundError as oException:
      raise FileNotFoundError(
        oException.args[0],
        "Certificate file %s or key file %s not found!" % (
          repr(sCertificateFilePath),
          repr(sKeyFilePath),
        ),
        *oException.args[2:],
      );
    except ssl.SSLError as oException:
      fShowDebugOutput("Cannot load certificate chain (keyfile = %s, certfile = %s): %s" % \
          (sKeyFilePath, sCertificateFilePath, oException.message));
      oException.message = "Cannot load certificate chain (keyfile = %s, certfile = %s): %s" % \
          (sKeyFilePath, sCertificateFilePath, oException.message);
      raise;
    return cClass(
      sbHost = sbHost,
      o0PythonSSLContextWithCheckHost = None,
      oPythonSSLContextWithoutCheckHost = oPythonSSLContextWithoutCheckHost,
      bServerSide = True,
    );
  
  @classmethod
  def foForClientWithHostAndCertificateFilePath(cClass,
    sbHost,
    sCertificateFilePath,
  ):
    fAssertTypes({
      "sbHost": (sbHost, bytes),
      "sCertificateFilePath": (sCertificateFilePath, str),
    });
    # Client side with key pinning
    oPythonSSLContextWithCheckHost = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);
    oPythonSSLContextWithCheckHost.check_hostname = True;
    oPythonSSLContextWithoutCheckHost = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);
    oPythonSSLContextWithoutCheckHost.check_hostname = False;
    try:
      oPythonSSLContextWithCheckHost.load_verify_locations(cafile = sCertificateFilePath);
      oPythonSSLContextWithoutCheckHost.load_verify_locations(cafile = sCertificateFilePath);
    except FileNotFoundError as oException:
      raise FileNotFoundError(oException.args[0], "Certificate file %s not found!" % (repr(sCertificateFilePath),), *oException.args[2:]);
    return cClass(
      sbHost = sbHost,
      o0PythonSSLContextWithCheckHost = oPythonSSLContextWithCheckHost,
      oPythonSSLContextWithoutCheckHost = oPythonSSLContextWithoutCheckHost,
      bServerSide = False,
    );
  
  @classmethod
  def foForClientWithHost(cClass,
    sbHost,
  ):
    fAssertTypes({
      "sbHost": (sbHost, bytes),
    });
    # Client side
    oPythonSSLContextWithCheckHost = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);
    oPythonSSLContextWithCheckHost.check_hostname = True;
    oPythonSSLContextWithCheckHost.load_default_certs();
    
    oPythonSSLContextWithoutCheckHost = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);
    oPythonSSLContextWithoutCheckHost.check_hostname = False;
    oPythonSSLContextWithoutCheckHost.load_default_certs();
    return cClass(
      sbHost = sbHost,
      o0PythonSSLContextWithCheckHost = oPythonSSLContextWithCheckHost,
      oPythonSSLContextWithoutCheckHost = oPythonSSLContextWithoutCheckHost,
      bServerSide = False,
    );
  
  @classmethod
  def foForClientWithHostWithoutVerification(cClass,
    sbHost,
  ):
    fAssertTypes({
      "sbHost": (sbHost, bytes),
    });
    # Client side
    oPythonSSLContextWithoutCheckHost = ssl._create_unverified_context();
    oPythonSSLContextWithoutCheckHost.check_hostname = False;
    oPythonSSLContextWithoutCheckHost.load_default_certs();
    return cClass(
      sbHost = sbHost,
      o0PythonSSLContextWithCheckHost = None,
      oPythonSSLContextWithoutCheckHost = oPythonSSLContextWithoutCheckHost,
      bServerSide = False,
      bUnverified = True,
    );
  
  @ShowDebugOutput
  def __init__(oSelf,
    *,
    sbHost,
    o0PythonSSLContextWithCheckHost,
    oPythonSSLContextWithoutCheckHost,
    bServerSide = False,
    bUnverified = False,
  ):
    fAssertTypes({
      "sbHost": (sbHost, bytes),
      "bServerSide": (bServerSide, bool),
      "bUnverified": (bServerSide, bool),
    });
    oSelf.__sbHost = sbHost;
    oSelf.__o0PythonSSLContextWithCheckHost = o0PythonSSLContextWithCheckHost;
    oSelf.__oPythonSSLContextWithoutCheckHost = oPythonSSLContextWithoutCheckHost;
    oSelf.__s0RootCertificateFilePath = None;
    oSelf.__bServerSide = bServerSide;
    oSelf.__bUnverified = bUnverified;
  
  @property
  def bServerSide(oSelf):
    return oSelf.__bServerSide;
  
  @property
  def bClientSide(oSelf):
    return not oSelf.__bServerSide;
  
  @property
  def sbHost(oSelf):
    return oSelf.__sbHost;
  
  def fAddCertificateAuthority(oSelf,
    oCertificateAuthority,
  ):
    # late import to prevent import loops.
    from .cCertificateAuthority import cCertificateAuthority;
    fAssertTypes({
      "oCertificateAuthority": (oCertificateAuthority, cCertificateAuthority),
    });
    oSelf.__s0RootCertificateFilePath = oCertificateAuthority.fsGetRootCertificateFilePath();
    if oSelf.__o0PythonSSLContextWithCheckHost:
      oSelf.__o0PythonSSLContextWithCheckHost.load_verify_locations(oSelf.__s0RootCertificateFilePath);
    oSelf.__oPythonSSLContextWithoutCheckHost.load_verify_locations(oSelf.__s0RootCertificateFilePath);
  
  @ShowDebugOutput
  def foWrapSocket(oSelf,
    oPythonSocket,
    *,
    n0zTimeoutInSeconds = zNotProvided,
    bzCheckHost = zNotProvided,
  ):
    fAssertTypes({
      "oPythonSocket": (oPythonSocket, socket.socket),
      "n0zTimeoutInSeconds": (n0zTimeoutInSeconds, int, float, None, zNotProvided),
      "bzCheckHost": (bzCheckHost, bool, zNotProvided),
    });
    n0TimeoutInSeconds = fxGetFirstProvidedValue(n0zTimeoutInSeconds, oSelf.n0DefaultSecureTimeoutInSeconds);
    txRemoteAddress = oPythonSocket.getpeername();
    dxDetails = {
      "oSSLContext": oSelf,
      "n0TimeoutInSeconds" : n0TimeoutInSeconds,
      "sRemoteAddress": "%s:%d" % (txRemoteAddress[0], txRemoteAddress[1]),
    };
    if n0TimeoutInSeconds is not None and n0TimeoutInSeconds <= 0:
      raise cSSLSecureTimeoutException(
        "Timeout before socket could be secured.",
        dxDetails = dxDetails,
      );
    n0EndTime = time.time() + n0TimeoutInSeconds if n0TimeoutInSeconds else None;
    bCheckHost = fxGetFirstProvidedValue(bzCheckHost, not oSelf.bServerSide);
    if bCheckHost:
      assert oSelf.__o0PythonSSLContextWithCheckHost, \
          "Cannot check host when using %s" % oSelf;
      oPythonSSLContext = oSelf.__o0PythonSSLContextWithCheckHost;
    else:
      oPythonSSLContext = oSelf.__oPythonSSLContextWithoutCheckHost;
    fShowDebugOutput("Wrapping socket%s..." % (" (timeout = %ss)" % n0TimeoutInSeconds if n0TimeoutInSeconds is not None else ""));
    oPythonSocket.settimeout(n0TimeoutInSeconds);
    try:
      oPythonSSLSocket = oPythonSSLContext.wrap_socket(
        sock = oPythonSocket,
        server_side = oSelf.bServerSide,
        server_hostname = None if oSelf.bServerSide else oSelf.sbHost,
        do_handshake_on_connect = False,
      );
    except ssl.SSLError as oException:
      fShowDebugOutput("Exception while wrapping socket in SSL/TLS: %s" % repr(oException));
      dxDetails["oException"] = oException;
      raise cSSLWrapSocketException(
        "Could not create secure socket.",
        dxDetails = dxDetails,
      );
    if n0EndTime is not None and time.time() > n0EndTime:
      raise cSSLSecureTimeoutException(
        "Timeout before socket could be secured.",
        dxDetails = dxDetails,
      );
    assert oPythonSSLSocket, \
        "SSLContext.wrap_socket(...) returned None!?";
    fShowDebugOutput("Performing handshake...");
    try:
      oPythonSSLSocket.do_handshake();
    except (socket.timeout, TimeoutError):
      oPythonSSLSocket.close();
      raise cSSLSecureTimeoutException(
        "Timeout before socket could be secured.",
        dxDetails = dxDetails,
      );
    except (ConnectionRefusedError, ssl.SSLError) as oException:
      fShowDebugOutput("Exception while performing SSL/TLS handshake: %s" % repr(oException));
      dxDetails["oException"] = oException;
      if gbDebugOutput:
        print("\n╔═══ SSL HANDSHAKE EXCEPTION ═══");
        print("╠═Exception: %s" % repr(oException));
        asDisplayedPropertyNames = [sName for sName in dir(oException) if not sName.startswith("__")];
        for sName in asDisplayedPropertyNames:
          sPrefix = "└" if sName == asDisplayedPropertyNames[-1] else "├";
          try:
            xValue = getattr(oException, sName);
          except Exception as oGetPropertyException:
            print("║ %s─ %-10s *CANNOT ACCESS*: %s" % (sPrefix, sName + ":", repr(oGetPropertyException)));
          else:
            print("║ %s─ %-10s %s" % (sPrefix, sName + ":", repr(xValue)));
      try:
        dxDetails["dxPeerCertificate"] = oPythonSSLSocket.getpeercert();
      except ValueError:
        pass;
####
# ssl.get_server_certificate makes a new connection, which is a side-effect I want to avoid.
#      if oSelf.bClientSide:
#        try:
#          dxDetails["sPeerPEMCertificate"] = ssl.get_server_certificate(oPythonSSLSocket.getpeername());
#        except ConnectionRefusedError:
#          pass;
####
      if hasattr(oPythonSSLSocket, "_sslobj"):
####
# This is undocumented, so I don't know what is what. A bit of experimentation suggests
# the unverified chain has all certs while the verified chain has a subset.
#        print("Verified: %s" % repr(oPythonSSLSocket._sslobj.get_verified_chain()));
#        print("Unverified: %s" % repr(oPythonSSLSocket._sslobj.get_unverified_chain()));
####
        if gbDebugOutput:
          print("╠═oPythonSSLSocket._sslobj: %s" % repr(oException));
          asDisplayedPropertyNames = [sName for sName in dir(oPythonSSLSocket._sslobj) if not sName.startswith("__")];
          for sName in asDisplayedPropertyNames:
            sPrefix = "└" if sName == asDisplayedPropertyNames[-1] else "├";
            try:
              xValue = getattr(oPythonSSLSocket._sslobj, sName);
            except Exception as oGetPropertyException:
              print("║ %s─ %-16s *EXCEPTION* %s" % (sPrefix, sName + ":", repr(oGetPropertyException)));
            else:
              if not callable(xValue):
                print("║ %s─ %-16s %s" % (sPrefix, sName + ":", repr(xValue)));
              else:
                try:
                  xReturnValue = xValue();
                except Exception as oCallMethodException:
                  print("║ %s─ %-16s *EXCEPTION* %s" % (sPrefix, sName + "():", repr(oCallMethodException)));
                else:
                  print("║ %s─ %-16s %s" % (sPrefix, sName + "():", repr(xReturnValue)));
        aoCertificatesInChain = oPythonSSLSocket._sslobj.get_unverified_chain();
        if aoCertificatesInChain:
          adxCertificatesInChain = [oCertificate.get_info() for oCertificate in aoCertificatesInChain];
          dxDetails["asCertificateSubjectNames"] = fasGetCertificateSubjectNames(adxCertificatesInChain);
          dxDetails["asCertificateIssuerNames"] = fasGetCertificateChainIssuerNames(adxCertificatesInChain);
        print("╠═Certificate chain");
        print("║ Verified: %s" % repr(oPythonSSLSocket._sslobj.get_verified_chain()));
        print("║ Unverified: %s" % repr(oPythonSSLSocket._sslobj.get_unverified_chain()));
        if dxDetails.get("dxPeerCertificate"):
          for sName in dir(dxDetails["dxPeerCertificate"]):
            print("║ %s: %s" % (sName, repr(dxDetails["dxPeerCertificate"][sName])));
        if dxDetails.get("asCertificateIssuerNames"):
          print("║ Issuers: %s" % ", ".join(dxDetails.get("asCertificateIssuerNames")));
####
# This has been disabled above, so don't bother.
#        if dxDetails.get("sPeerPEMCertificate"):
#          print("-- PEM certificate ---");
#          print(dxDetails["sPeerPEMCertificate"]);
####
        print("╚════════");
      oPythonSSLSocket.close();
      if isinstance(oException, ConnectionRefusedError):
        raise cSSLSecureHandshakeException(
          "The remote host disconnected during the secure handshake.",
          dxDetails = dxDetails,
        );
      elif oException.reason == "WRONG_VERSION_NUMBER":
        raise cSSLSecureHandshakeException(
          "The remote host reported a wrong SSL version number; it may not support SSL/TLS.",
          dxDetails = dxDetails,
        );
      elif oException.args[1].find("ALERT_UNKNOWN_CA") != -1 or oException.args[1].find("invalid CA certificate") != -1:
        if oSelf.bServerSide and not bCheckHost:
          raise cSSLSecureHandshakeException(
            "The remote host refused our certificate.",
            dxDetails = dxDetails,
          );
        raise cSSLUnknownCertificateAuthorityException(
          "The remote host is using a certificate signed by an unknown Certificate Authority%s" % (
            " for %s" % repr(oSelf.sbHost)[1:],
          ),
          dxDetails = dxDetails,
        );
      elif oException.reason == "CERTIFICATE_VERIFY_FAILED":
        if oException.verify_code == 3:
          raise cSSLInvalidCertificateRevocationListNotAvailableException(
            "The remote host provided a certificate with a revocation list that is not available%s" % (
              " for %s" % repr(oSelf.sbHost)[1:],
            ),
            dxDetails = dxDetails,
          );
        elif oException.verify_code == 10:
          raise cSSLInvalidCertificateExpiredException(
            "The remote host provided a certificate that is expired%s" % (
              " for %s" % repr(oSelf.sbHost)[1:],
            ),
            dxDetails = dxDetails,
          );
        elif oException.verify_code == 18:
          raise cSSLInvalidSelfSignedCertificateException(
            "The remote host provided a self-signed certificate%s" % (
              " for %s" % repr(oSelf.sbHost)[1:],
            ),
            dxDetails = dxDetails,
          );
        elif oException.verify_code == 19:
          raise cSSLInvalidSelfSignedCertificateInChainException(
            "The remote host provided a self-signed certificate in the certificate chain%s" % (
              " for %s" % repr(oSelf.sbHost)[1:],
            ),
            dxDetails = dxDetails,
          );
        elif oException.verify_code == 20:
          raise cSSLInvalidCertificateChainException(
            "The remote host provided a certificate with an invalid certificate chain%s" % (
              " for %s" % repr(oSelf.sbHost)[1:],
            ),
            dxDetails = dxDetails,
          );
        elif oException.verify_code == 62:
          raise cSSLInvalidHostForCertificateException(
            "The remote host provided a certificate that is not valid%s" % (
              " for %s" % repr(oSelf.sbHost)[1:],
            ),
            dxDetails = dxDetails,
          );
        else:
          raise;
          raise cSSLInvalidCertificateException(
            "The remote host provided an invalid certificate",
            dxDetails = dxDetails,
          );
      else:
        dxDetails["oException"] = oException;
        raise;
        raise cSSLSecureHandshakeException(
          "Could not perform SSL/TLS handshake for reasons that aren't handled yet.",
          dxDetails = dxDetails,
        );
    fShowDebugOutput("Connection secured.");
    return oPythonSSLSocket;
  
  def fasGetDetails(oSelf):
    # This is done without a property lock, so race-conditions exist and it
    # approximates the real values.
    adxPythonCertificateInformation  = oSelf.__oPythonSSLContextWithoutCheckHost.get_ca_certs();
    if oSelf.__bServerSide:
      asCertificates = [];
      s0Host = None;
      for dxPythonCertificateInformation in adxPythonCertificateInformation:
        s0OrganizationName = None;
        s0CommonName = None;
        ttsSubjectData = dxPythonCertificateInformation["subject"];
        for ttsData in ttsSubjectData:
          assert len(ttsData) == 1, \
              "Expected a tuple with a single value, got %s" % repr(ttsData);
          (sName, sValue) = ttsData[0];
          if sName == "organizationName":
            s0OrganizationName = sValue;
          elif sName == "commonName":
            s0CommonName = sValue;
            if s0Host is None:
              s0Host = s0CommonName;
            else:
              s0CommonName += "(repeat!)" if s0Host == sValue else "(different!?)"; # Mark additional commonName values
        # Must be in the first certificate!
        assert s0Host, \
            "First certificate in chain does not contain 'commonName' value! %s" % repr(ttsSubjectData);
        assert s0CommonName or s0OrganizationName, \
            "Python certificate information does not contain 'organizationName' value! %s" % repr(ttsSubjectData);
        sSerialNumber = dxPythonCertificateInformation["serialNumber"];
        asCertificates.append("%s#%s" % (
          ("%s@%s" % (s0CommonName, s0OrganizationName)) if s0CommonName and s0OrganizationName else
              s0CommonName if s0CommonName else
              s0OrganizationName if s0OrganizationName else
              "",
          sSerialNumber
        ));
      if asCertificates:
        sNotes = "certificate chain=%s" % " => ".join(asCertificates);
      else:
        sNotes = "no certificate chain";
    else:
      sNotes = "%d certificate authorities" % len(adxPythonCertificateInformation);
    return [s for s in [
      "host=%s" % str(oSelf.__sbHost, "utf-8", "strict"),
      "%s side" % ("server" if oSelf.__bServerSide else "client"),
      "UNVERIFIED" if oSelf.__bUnverified else None,
      "root certificate file=%s" % oSelf.__s0RootCertificateFilePath if oSelf.__s0RootCertificateFilePath is not None else None,
      sNotes,
    ] if s];
  
  def __repr__(oSelf):
    sModuleName = ".".join(oSelf.__class__.__module__.split(".")[:-1]);
    return "<%s.%s#%X|%s>" % (sModuleName, oSelf.__class__.__name__, id(oSelf), "|".join(oSelf.fasGetDetails()));
  
  def __str__(oSelf):
    return "%s#%X{%s}" % (oSelf.__class__.__name__, id(oSelf), ", ".join(oSelf.fasGetDetails()));

from .mExceptions import acExceptions;
for cException in acExceptions:
  setattr(cSSLContext, cException.__name__, cException);
