using Dahomey.Cbor;
using NtCoreLib.Ndr.Marshal;
using NtCoreLib.Security.Authorization;
using Shwmae.Ngc.ESS.Keys;
using Shwmae.Ngc.Interface.Protectors;
using Shwmae.TPM;
using Shwmae.Vault;
using Shwmae.VBS;
using System;
using System.Dynamic;
using System.IO;
using System.Linq;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tpm2Lib;

namespace Shwmae.Ngc.ESS.Protectors {
    internal class BioProtectorESS : NgcProtectorESS,  IBioProtector {

        public override ProtectorType ProtectorType => ProtectorType.Bio;

        public SecretStore SecureBioSecretStore { get; set; }
        public byte[] AesAuthData => bioProtectedPassword.AesAuthData;
        public byte[] AesTag => bioProtectedPassword.AesTag;
        public byte[] AesNonce => bioProtectedPassword.AesNonce;
        public byte[] AesEncBioKeys => bioProtectedPassword.AesEncKeys;
        public BioEncryptionType BioEncryptionType => bioProtectedPassword.Type;
       public override bool IsValid { get; protected set; }

        public byte[] BioPassword { get; private set; }

        BioProtectedPassword bioProtectedPassword;

        byte[] authCtxSecret;


        public BioProtectorESS(NgcContainerESS user, JsonElement bioElement) : base(user, bioElement) {

            dynamic bioProtector = bioElement.Deserialize<ExpandoObject>();

            var bpp = bioProtector.bioProtectedPassword.ToString();
            if (string.IsNullOrEmpty(bpp)) {
                IsValid = false;
                return;
            }

            IsValid = true;

            bioProtectedPassword = new BioProtectedPassword(Convert.FromBase64String(bpp));

            authCtxSecret = GetBioVaultCredential();
   
            var encSecretStore = Convert.FromBase64String(((JsonElement)bioProtector.secretStore).GetProperty("encryptedCbor").ToString());
            if (user.Decryption != null) {
                ReadSecretStore(user.Decryption.Decrypt(encSecretStore));
            }

            var encBioSecretStore = Convert.FromBase64String(((JsonElement)bioProtector.secureBioSecretStore).GetProperty("encryptedCbor").ToString());
            if (user.Decryption != null) {
                SecureBioSecretStore = Cbor.Deserialize<SecretStore>(user.Decryption.Decrypt(encBioSecretStore));                
            }
        }
        public override bool Authenticate() {

            //There are two seperate scenarios for the Biometric protector. The SecureBioSecretStore is not protected by
            //the TPM at all and only bound to IUM. But for authentication, the NGC service will get a signed nonce from
            //BioIso and provide this as the authentication material which the signature is validated by NgcIso.
            //
            //The main SecretStore is TPM bound to a secret which is stored inside the vault as was the case with the original Windows Hello.
            //This is to support scenarios where the user has configured to allow external biometric devices. But it seems
            //whether this setting is enabled or not, the TPM PIN protected secret store is created regardless

            if (((NgcContainerESS)User).Decryption != null) { 
                bool result_tpm = DecryptTPMBoundSecretStore();
                bool result_secure = DecryptNonTPMBoundSecretStore();
                return result_tpm | result_secure;

            } else if(User.Options.NgcIsoClient != null) {

                GetBioPassword();
                long? ticket = 0;

                try {

                    using (var ctx = Utils.Impersonate("LocalService")) {
                        User.Options.NgcIsoClient.s_NgcIsoOpenContainer(User.Id, out var containerCtx);
                        User.Options.NgcIsoClient.s_NgcIsoAuthenticateProtector(containerCtx, new NdrEnum16(2), BioPassword.Length, BioPassword, out var status, out var ticket1, ref ticket);

                        if (status == 0) {
                            Ticket = ticket1;
                            return true;
                        }
                    }

                } catch (Exception) {
                }
            }

            return false;
        }

        public byte[] GetBioVaultCredential() {

            if (BioEncryptionType == BioEncryptionType.Aes) {
                if (User.Options.BioProtectorKey != null) {
                    return User.Options.BioProtectorKey.FromHex();
                } else {
                    var bioKey = User.DecryptedCredentials.FirstOrDefault(dc => dc is BioCredential && dc.Identity == User.Sid);
                    if (bioKey != null) {
                        return (((BioCredential)bioKey).ProtectorKey);
                    }
                }
            }

            return null;
        }

        bool DecryptNonTPMBoundSecretStore() {

            if (SecureBioSecretStore == null || ((NgcContainerESS)User).Decryption == null)
                return false;

            SecureBioSecretStore.DecryptSecretStoreKeys(((NgcContainerESS)User).Decryption);
            return true;
        }

        void GetBioPassword(){

            if (authCtxSecret == null)
                return;

            var reader = new BinaryReader(new MemoryStream(bioProtectedPassword.Decrypt(authCtxSecret)));
            var sid = new Sid(reader.ReadBytes(0x44));

            if (sid != User.Sid)
            {
                throw new InvalidOperationException($"Decrypted Bio Password SID {sid} != Container SID {User.Sid}");
            }

            var passwordLen = reader.ReadInt32();
            BioPassword = reader.ReadBytes(passwordLen);
        }

        bool DecryptTPMBoundSecretStore() {

            if (authCtxSecret == null || SecretStore == null || ((NgcContainerESS)User).Decryption == null)
                return false;

            var reader = new BinaryReader(new MemoryStream(bioProtectedPassword.Decrypt(authCtxSecret)));
            var sid = new Sid(reader.ReadBytes(0x44));

            if (sid != User.Sid) {
                throw new InvalidOperationException($"Decrypted Bio Password SID {sid} != Container SID {User.Sid}");
            }

            var passwordLen = reader.ReadInt32();
            BioPassword = reader.ReadBytes(passwordLen);

            var device = new TbsDevice();
            device.Connect();
            var tpm = new Tpm2(device);

            //PIN AuthContext is TPM sealed data where the auth data is SHA256(UTF8(pin))
            //For the BIO protector the PIN is obtained by decrypting a vault credential
            var authContext = new AuthContext(Convert.FromBase64String(SecretStore.SEK.AuthContext));
            var pub = Marshaller.FromTpmRepresentation<TpmPublic>(authContext.PublicKey.Skip(2).ToArray());
            var priv = Marshaller.FromTpmRepresentation<TpmPrivate>(authContext.PrivateKey);
            var pinSealedKey = tpm.Load(TpmUtils.WindowsRSASRK, priv, pub);
            AesKey pinKey;

            try {
                pinSealedKey.Auth = SHA256.Create().ComputeHash(BioPassword);
                pinKey = new AesKey(new DecryptedKey(tpm.Unseal(pinSealedKey)));
            } catch (Exception) {
                return false;
            }

            //The SecretStore SEK key is then decrypted using the unsealed PIN tied blob
            SecretStore.DecryptSecretStoreKeys(pinKey.Key, authContext.IV, ((NgcContainerESS)User).Decryption);
            return true;
        }
    }
}