using System;
using System.Collections.Generic;
using Tpm2Lib;

namespace Shwmae.VBS {
    internal class NgcIsoClientTpmSupport : NgcIsoClient {

        Dictionary<long, byte[]> PendingResponses = new Dictionary<long, byte[]>();
        TbsDevice tbsDevice = new TbsDevice();
        Random rng = new Random();
        bool debug;

        CommandModifier defaultModifer = new CommandModifier() {
            ActiveLocality = 0,
            ActivePriority = TBS_COMMAND_PRIORITY.NORMAL
        };

        public NgcIsoClientTpmSupport(bool debug = false) {
            this.debug = debug;
            tbsDevice.Connect();
        }

        public long TbsHandle() {
            return (long)tbsDevice.GetHandle(UIntPtr.Zero);
        }

        public TbsDevice Device() {
            return tbsDevice;
        }
  

        protected override int c_NgcIsoTpmGetResponseCallback(ref long tbsHandle, long response_ptr, int total_size, int offset, ref byte[] buffer, ref int buffer_size) {

            if (!PendingResponses.ContainsKey(response_ptr)) {
                return 0x57;
            }

            var copySize = total_size - offset;
            if (buffer_size <= total_size - offset) {
                copySize = buffer_size;
            }

            Array.Copy(PendingResponses[response_ptr], offset, buffer, 0, copySize);
            buffer_size = copySize;

            if (offset + copySize >= total_size) {
                PendingResponses.Remove(response_ptr);
            }

            return 0;
        }

        void SetResponse(byte[] response, ref int response_size, out long response_ptr) {
            response_size = response.Length;
            response_ptr = rng.Next();
            PendingResponses.Add(response_ptr, response);
        }

        protected override int c_NgcIsoTpmSubmitCommandCallback(ref long tbs_handle, byte[] cmd, int cmd_len, ref int response_size, out long response_ptr) {

            CrackedCommand cracked_cmd = null;

            if (debug) {
                cracked_cmd = CommandProcessor.CrackCommand(cmd);

                try {
                    Console.WriteLine(CommandProcessor.ParseCommand(cmd));
                } catch (TssException e) {
                    Console.WriteLine(cmd.Hex());
                    Console.WriteLine(e);
                }
            }

            tbsDevice.DispatchCommand(defaultModifer, cmd, out var response);

            if (debug) {
                try {
                    Console.WriteLine(CommandProcessor.ParseResponse(cracked_cmd.Header.CommandCode.ToString(), response));
                } catch (TssException e) {
                    Console.WriteLine(e);
                }
            }

            SetResponse(response, ref response_size, out response_ptr);
            return 0;
        }
    }
}
