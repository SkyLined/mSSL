gbDebugOutput = False;

def fasGetCertificateChainIssuerNames(adxCertificatesInChain):
  asIssuerNames = [];
  for dxCertificate in adxCertificatesInChain:
    if gbDebugOutput: print ("dxCertificate = %s" % repr(dxCertificate));
    tttsIssuerName_and_sValue = dxCertificate.get("issuer", tuple());
    if gbDebugOutput: print ("issuer = %s" % repr(tttsIssuerName_and_sValue));
    for ttsIssuerName_and_sValue in tttsIssuerName_and_sValue:
      if gbDebugOutput: print ("  ttsIssuerName_and_sValue = %s" % repr(ttsIssuerName_and_sValue));
      for (sName, sValue) in ttsIssuerName_and_sValue:
        if gbDebugOutput: print ("    %s = %s" % (repr(sName), repr(sValue)));
        if sName == "commonName":
          asIssuerNames.append(sValue);
  return asIssuerNames;
