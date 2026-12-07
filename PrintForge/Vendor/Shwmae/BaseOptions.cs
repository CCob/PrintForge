using System.Collections.Generic;

namespace Shwmae {

    //  Minimal shim for the vendored Shwmae PRT stack.  The original
    //  BaseOptions carried CommandLine attributes for Shwmae's own CLI; here we
    //  only need the plain members the vendored container / key / crypto code
    //  reads.  PrintForge populates these directly.
    enum ESSAuthMode {
        Official = 0,
        Exploit,
    }

    public class BaseOptions {
        public bool Verbose { get; set; }
        public string SystemDPAPI { get; set; }
        public string MachineDPAPI { get; set; }
        public string PIN { get; set; }
        public string SID { get; set; }
        public string RecoveryToken { get; set; }
        public string ContainerPath { get; set; }
        public IEnumerable<string> VbsLocalKey { get; set; }
        public string BioProtectorKey { get; set; }
        internal ESSAuthMode AuthMode { get; set; } = ESSAuthMode.Official;
        internal VBS.NgcIsoClientTpmSupport NgcIsoClient { get; set; }
    }
}
