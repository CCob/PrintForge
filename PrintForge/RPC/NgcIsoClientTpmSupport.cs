using System;
using System.Collections.Generic;
using Tpm2Lib;

namespace PrintForge.RPC.Ngc {

    //  Concrete NgcIso client that bridges the trustlet's TPM-callback
    //  interface through the local TBS to the physical TPM.  
    internal sealed class NgcIsoClientTpmSupport : Client {

        readonly Dictionary<long, byte[]> _pendingResponses = new Dictionary<long, byte[]>();
        readonly TbsDevice _tbs = new TbsDevice();
        readonly Random   _rng = new Random();

        readonly CommandModifier _defaultModifier = new CommandModifier {
            ActiveLocality = 0,
            ActivePriority = TBS_COMMAND_PRIORITY.NORMAL,
        };

        public NgcIsoClientTpmSupport() {
            _tbs.Connect();
        }

        public long TbsHandle() => (long)_tbs.GetHandle(UIntPtr.Zero);
        public TbsDevice Device() => _tbs;

        protected override int c_NgcIsoTpmSubmitCommandCallback(
                ref long tbsHandle, byte[] cmd, int cmdLen, ref int responseSize, out long responseId) {

            _tbs.DispatchCommand(_defaultModifier, cmd, out var response);
            responseSize = response.Length;
            responseId   = _rng.Next();
            _pendingResponses[responseId] = response;
            return 0;
        }

        protected override int c_NgcIsoTpmGetResponseCallback(
                ref long tbsHandle, long responseId, int totalSize, int offset,
                ref byte[] buffer, ref int bufferSize) {

            if (!_pendingResponses.TryGetValue(responseId, out var response))
                return 0x57;

            var remaining = totalSize - offset;
            var copySize  = bufferSize <= remaining ? bufferSize : remaining;

            Array.Copy(response, offset, buffer, 0, copySize);
            bufferSize = copySize;

            if (offset + copySize >= totalSize)
                _pendingResponses.Remove(responseId);

            return 0;
        }

        public new void Dispose() {
            try { _tbs.Dispose(); } catch { }
            try { base.Dispose(); } catch { }
        }
    }
}
