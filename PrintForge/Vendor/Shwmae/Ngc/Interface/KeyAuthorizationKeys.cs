using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Shwmae.Ngc.Interface {
    public class KeyAuthorizationKeys {

        public byte[] NoCacheSecret { get; }

        public byte[] CacheUnlockedSecret { get; }

        public byte[] CacheLockedSecret { get; }
    }
}
