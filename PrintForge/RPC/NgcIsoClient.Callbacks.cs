using NtCoreLib.Ndr.Marshal;
using System;

namespace PrintForge.RPC.Ngc {

    //  Trustlet → client callback plumbing.  NgcIso calls back into the
    //  client for every TPM operation and for VsmUtils::Velocity feature
    //  checks; the auto-generated Client only emits client → server, so
    //  we hand-write the callback receiver here.
    //
    //  Callback procs (verified against NgcIso's CallbackInterface
    //  registration):
    //      Proc 0  TpmSubmitCommand
    //      Proc 1  TpmGetResponse
    //      Proc 2  TpmClose
    //      Proc 3  QueryVelocity
    partial class Client {

        protected override INdrMarshalBuffer ReceiveSendCallback(int proc_num, INdrUnmarshalBuffer ndr_buffer) {
            if (Environment.GetEnvironmentVariable("PRINTSWAP_CALLBACK_TRACE") == "1")
                Console.WriteLine($"    [callback] NgcIso invoked callback proc {proc_num}");
            switch (proc_num) {
                case 0: return c_NgcIsoTpmSubmitCommandCallback_Marshal(ndr_buffer);
                case 1: return c_NgcIsoTpmGetResponseCallback_Marshal(ndr_buffer);
                case 2: return c_NgcIsoTpmCloseCallback_Marshal(ndr_buffer);
                case 3: return c_NgcIsoQueryVelocityCallback_Marshal(ndr_buffer);
                default: throw new NotImplementedException($"NgcIso callback proc {proc_num} not implemented");
            }
        }

        INdrMarshalBuffer c_NgcIsoQueryVelocityCallback_Marshal(INdrUnmarshalBuffer ndr_buffer) {
            var u = new _Unmarshal_Helper(ndr_buffer);
            var featureId = u.ReadUInt32();

            var ret = c_NgcIsoQueryVelocityCallback(featureId, out int enabled);

            var m = new _Marshal_Helper(CreateMarshalBuffer());
            try {
                m.WriteInt32(enabled);
                m.WriteInt32(ret);
                return m;
            } finally {
                u.Dispose();
            }
        }

        protected virtual int c_NgcIsoQueryVelocityCallback(uint featureId, out int enabled) {
            enabled = 1;
            return 0;
        }

        INdrMarshalBuffer c_NgcIsoTpmSubmitCommandCallback_Marshal(INdrUnmarshalBuffer ndr_buffer) {
            var u = new _Unmarshal_Helper(ndr_buffer);
            var p0 = u.ReadInt64();                     // TBS handle
            var p1 = u.ReadConformantByteArray();       // command
            var p2 = u.ReadInt32();                     // command length
            var p3 = u.ReadInt32();                     // response size (in)

            var ret = c_NgcIsoTpmSubmitCommandCallback(ref p0, p1, p2, ref p3, out long p4);

            var m = new _Marshal_Helper(CreateMarshalBuffer());
            try {
                m.WriteInt64(p0);
                m.WriteInt32(p3);
                m.WriteInt64(p4);
                m.WriteInt32(ret);
                return m;
            } finally {
                u.Dispose();
            }
        }

        INdrMarshalBuffer c_NgcIsoTpmGetResponseCallback_Marshal(INdrUnmarshalBuffer ndr_buffer) {
            var u = new _Unmarshal_Helper(ndr_buffer);
            var p0 = u.ReadInt64();
            var p1 = u.ReadInt64();
            var p2 = u.ReadInt32();
            var p3 = u.ReadInt32();
            var p4 = u.ReadReferent<byte[]>(new Func<byte[]>(u.ReadConformantArray<byte>), false);
            var p5 = u.ReadInt32();

            var ret = c_NgcIsoTpmGetResponseCallback(ref p0, p1, p2, p3, ref p4, ref p5);

            var m = new _Marshal_Helper(CreateMarshalBuffer());
            try {
                m.WriteInt64(p0);
                m.WriteReferent(p4, new Action<byte[], long>(m.WriteConformantArray), NdrMarshalUtils.DeRef(p5));
                m.WriteInt32(p5);
                m.WriteInt32(ret);
                return m;
            } finally {
                u.Dispose();
            }
        }

        INdrMarshalBuffer c_NgcIsoTpmCloseCallback_Marshal(INdrUnmarshalBuffer ndr_buffer) {
            var u = new _Unmarshal_Helper(ndr_buffer);
            var p0 = u.ReadInt64();

            var ret = c_NgcIsoTpmCloseCallback(ref p0);

            var m = new _Marshal_Helper(CreateMarshalBuffer());
            try {
                m.WriteInt64(p0);
                m.WriteInt32(ret);
                return m;
            } finally {
                u.Dispose();
            }
        }

        //  Defaults return 0x57 (ERROR_INVALID_PARAMETER) so the trustlet
        //  aborts fast if a subclass forgot to override.
        const int ERROR_INVALID_PARAMETER = 0x57;

        protected virtual int c_NgcIsoTpmSubmitCommandCallback(
                ref long tbsHandle, byte[] cmd, int cmdLen, ref int responseSize, out long responseId) {
            responseId = 0;
            return ERROR_INVALID_PARAMETER;
        }

        protected virtual int c_NgcIsoTpmGetResponseCallback(
                ref long tbsHandle, long responseId, int totalSize, int offset,
                ref byte[] buffer, ref int bufferSize) {
            return ERROR_INVALID_PARAMETER;
        }

        protected virtual int c_NgcIsoTpmCloseCallback(ref long tbsHandle) {
            return 0;
        }
    }
}
