using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Tpm2Lib;

namespace Shwmae.TPM {


    public class Tpm2bStructure {
        public ushort Size;
        public byte[] Buffer;

        public byte[] ToBytes() {
            return BitConverter.GetBytes(Size).Reverse().Concat(Buffer).ToArray();
        }
    }

    public class PCPBlob {

        public static Tpm2bStructure ReadTpm2bStructure(BinaryReader reader) {
            ushort size = reader.ReadUInt16();
            byte[] buffer = reader.ReadBytes(size);
            return new Tpm2bStructure { Size = size, Buffer = buffer };
        }       

        public TpmPublic Public { get; private set; }

        public TpmPrivate Private { get; private set; }

        public PCPBlob(byte[] blob) {
            using (var ms = new MemoryStream(blob)) {
                using (var reader = new BinaryReader(ms)) {
                    try {
                        var magic = reader.ReadUInt32();
                        var header_size = reader.ReadInt32();                        
                        var version = reader.ReadUInt32();
                        var flags = reader.ReadUInt32();
                        var public_size = reader.ReadInt32();
                        var private_size = reader.ReadInt32();
                        ms.Position = header_size;
                      
                        Public = Marshaller.FromTpmRepresentation<TpmPublic>(reader.ReadBytes(public_size).Skip(2).ToArray());                                         
                        Private = Marshaller.FromTpmRepresentation<TpmPrivate>(reader.ReadBytes(private_size));
                                      
                    } catch (Exception ex) {
                        Console.WriteLine($"Error parsing blob: {ex.Message}");
                    }
                }
            }
        }
    }
}



