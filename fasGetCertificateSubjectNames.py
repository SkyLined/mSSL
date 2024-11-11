gbDebugOutput = False;

def fasGetCertificateSubjectNames(adxCertificatesInChain):
  dxCertificate = adxCertificatesInChain[0];
  if gbDebugOutput: print ("dxCertificate = %s" % repr(dxCertificate));
  asSubjectNames = set();
  tttsSubjectName_and_sValue = dxCertificate.get("subject", tuple());
  if gbDebugOutput: print ("subject name = %s" % repr(tttsSubjectName_and_sValue));
  for ttsSubjectName_and_sValue in tttsSubjectName_and_sValue:
    if gbDebugOutput: print ("  ttsName_and_sValue = %s" % repr(ttsSubjectName_and_sValue));
    for (sName, sValue) in ttsSubjectName_and_sValue:
      if gbDebugOutput: print ("    %s = %s" % (repr(sName), repr(sValue)));
      if sName == "commonName":
        asSubjectNames.add(sValue);
  ttsSubjectAltName_and_sValue = dxCertificate.get("subjectAltName", tuple());
  if gbDebugOutput: print ("subject alt name = %s" % repr(ttsSubjectAltName_and_sValue));
  for (sName, sValue) in ttsSubjectAltName_and_sValue:
    if gbDebugOutput: print ("  %s = %s" % (repr(sName), repr(sValue)));
    if sName == "DNS":
      asSubjectNames.add(sValue);
  return list(asSubjectNames);
