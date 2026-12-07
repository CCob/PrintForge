using System;
using System.Collections.Generic;
using System.Dynamic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Dahomey.Cbor;
using Dahomey.Cbor.Attributes;
using Dahomey.Cbor.Serialization.Conventions;
using DPAPI;
using NtCoreLib;
using NtCoreLib.Security.Authorization;
using Shwmae.Ngc.ESS.Keys;
using Shwmae.Ngc.ESS.Protectors;
using Shwmae.Ngc.Interface;
using Shwmae.Ngc.Interface.Protectors;
using Shwmae.Vault;
using Shwmae.VBS;

namespace Shwmae.Ngc.ESS {

    [CborNamingConvention(typeof(CamelCaseNamingConvention))]
    public class ProtectedProperties {
        public ushort[] SecureId { get; private set; }

        public AuthPub AuthPub { get; private set; }
    }

    public class AuthPub {
        public string SoftwareCacheNoneSecret { get; private set; }
        public string SoftwareCacheUnderLockSecret { get; private set; }
        public string SoftwareCacheWhenUnlockedSecret { get; private set; }
    }

    internal class NgcContainerESS : NgcContainerGeneric {

        public IIumDecrypt Decryption { get; private set; }
       
        public string SecureId { get; private set;}

        public ProtectedProperties ProtectedProperties { get; private set;}

        public NgcContainerESS(string path, IIumDecrypt decryption, IEnumerable<DecryptedCredential> decryptedCredentials,
            IMasterKeyProvider masterKeyProvider, BaseOptions options) : base(masterKeyProvider, decryptedCredentials, options) {

            using (var ctx = Utils.Impersonate("SYSTEM")) {
                dynamic container = JsonSerializer.Deserialize<ExpandoObject>(File.ReadAllText(System.IO.Path.Combine(path, "Container.json")));
                Path = path;
                Id = new Guid(container.id.ToString());
                Sid = new Sid(container.sid.ToString());
                Decryption = decryption;
                
                var encProperties = Convert.FromBase64String(((JsonElement)container.protectedProperties).GetProperty("encryptedCbor").ToString());

                if (decryption != null) {
                    ProtectedProperties = Cbor.Deserialize<ProtectedProperties>(decryption.Decrypt(encProperties));
                }

                Protectors = NgcProtectorESS.GetUserProtectors(this).ToArray();
                Keys = NgcKeyESS.GetNgcKeys(this).ToArray();

                var recoveryProtector = Protectors.FirstOrDefault(p => p is RecoveryProtectorESS);
                if (recoveryProtector != null)
                {
                    RecoveryKey = ((RecoveryProtectorESS)recoveryProtector).EncryptedRecoveryKey;
                }
            }        
        }

        public override INgcProtector GetFirstDecryptedProtector() {
            foreach (var protector in Protectors) {
                if(protector.Authenticate())
                    return protector;           
            }
            return null;
        }
    }
}
