class Ampul < Formula
  desc "Hardware-isolated MicroVM sandboxes stored in a single portable SQLite file"
  homepage "https://github.com/kilnlab/ampul"
  version "0.5.0"
  license any_of: ["Apache-2.0", "MIT"]

  on_macos do
    on_arm do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-aarch64-apple-darwin.tar.gz"
      sha256 "7431e734674bc92ceb1a99e0dfb699e03ae1340414e348022fa66f31737ebd4b"
    end

    depends_on "slp/krun/libkrun"
  end

  on_linux do
    on_intel do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "ae0fa9918a049e54250041ec639f63193e139f8bf6a51ecf07913370df5c8550"
    end

    on_arm do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "913749b0aaff442430897adc455cee23163407db7d72f383549ddcd6f1b02134"
    end
  end

  def install
    bin.install "ampul"
    if OS.mac? && File.exist?("entitlements.plist")
      system "/usr/bin/codesign", "--entitlements", "entitlements.plist",
             "--force", "-s", "-", bin/"ampul"
    end
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ampul --version")
  end
end
