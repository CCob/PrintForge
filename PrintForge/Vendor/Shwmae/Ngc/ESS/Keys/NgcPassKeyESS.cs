using Shwmae.Ngc.ESS.Protectors;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography;
using System;
using Shwmae.Ngc.Interface.Keys;
using Dahomey.Cbor.ObjectModel;
using Dahomey.Cbor;

namespace Shwmae.Ngc.ESS.Keys {
    internal class NgcPassKeyESS : NgcKeyESS , IPassKey {

        public string RpId { get; private set; }
        public string UserName { get; private set; }
        public string DisplayName { get; private set; }
        public byte[] UserId { get; private set; }
        public byte[] PublicKey { get; private set; } = new byte[0];
        public byte[] CredentialId { get; private set; } = new byte[0];
        public byte[] Icon { get; private set; } = new byte[0];
        public uint SignCount { get; private set; }

        string FidoAccountInfo;

        public NgcPassKeyESS(NgcContainerESS user, dynamic fidoKey, string keyId) : base(user, (object)fidoKey, keyId) {
            FidoAccountInfo = fidoKey.fidoAccountInfo.ToString();

            var passkeyObj = Cbor.Deserialize<CborObject>(Convert.FromBase64String(FidoAccountInfo));

            if (passkeyObj.TryGetValue(CborValueConvert.ToValue(2), out var rpInfo)) {
                RpId = Utils.StripQuotes(((CborObject)rpInfo)[CborValueConvert.ToValue("id")].ToString());
            }

            if (passkeyObj.TryGetValue(CborValueConvert.ToValue(3), out var userInfo)) {
                var userId = ((CborObject)userInfo)[CborValueConvert.ToValue("id")].ToString();

                if (userId[0] == 'h') {
                    UserId = userId.Substring(2, userId.Length - 2).FromHex();
                } else {
                    throw new NotImplementedException("Only hex encoded string type currently supported");
                }

                UserName = Utils.StripQuotes(((CborObject)userInfo)[CborValueConvert.ToValue("name")].ToString());
                DisplayName = Utils.StripQuotes(((CborObject)userInfo)[CborValueConvert.ToValue("displayName")].ToString());
            }

            try {
                using (var key = CngKey.Open(KeyId, new CngProvider("Microsoft Platform Crypto Provider"))) {

                    byte[] rawKey = null;

                    if (key.AlgorithmGroup == CngAlgorithmGroup.Rsa) {
                        PublicKey = key.Export(CngKeyBlobFormat.GenericPublicBlob);
                        //skip BCRYPT_RSAKEY_BLOB header size
                        rawKey = PublicKey.Skip(0x18).ToArray();
                    } else if (key.AlgorithmGroup == CngAlgorithmGroup.ECDsa) {
                        //skip BCRYPT_ECCKEY_BLOB header size
                        PublicKey = key.Export(CngKeyBlobFormat.EccPublicBlob);
                        rawKey = PublicKey.Skip(8).ToArray();
                    }

                    CredentialId = SHA256.Create().ComputeHash(rawKey);
                }
            } catch (CryptographicException){
                
            }
        }
    }
}