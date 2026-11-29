# Browser build: no `file` binary, so detect the formats steglab cares about from magic bytes.
module ZSteg
  class FileCmd
    MAGICS = [
      ["\x89PNG\r\n\x1a\n".b, "PNG image data"], ["\xff\xd8\xff".b, "JPEG image data"],
      ["GIF87a".b, "GIF image data, version 87a"], ["GIF89a".b, "GIF image data, version 89a"],
      ["PK\x03\x04".b, "Zip archive data"], ["%PDF-".b, "PDF document"],
      ["Rar!\x1a\x07".b, "RAR archive data"], ["7z\xbc\xaf\x27\x1c".b, "7-zip archive data"],
      ["\x1f\x8b\x08".b, "gzip compressed data"], ["\xfd7zXZ\x00".b, "XZ compressed data"],
      ["BZh".b, "bzip2 compressed data"], ["\x7fELF".b, "ELF executable"],
      ["SQLite format 3\x00".b, "SQLite 3.x database"], ["OggS".b, "Ogg data"],
      ["II*\x00".b, "TIFF image data, little-endian"], ["MM\x00*".b, "TIFF image data, big-endian"],
    ]
    def start!; end
    def stop!; end
    def check_data data
      d = data.b
      return "RIFF (little-endian) data" if d.start_with?("RIFF".b) && %w[WAVE WEBP AVI\ ].include?(d[8, 4])
      return "BMP image data" if d.start_with?("BM".b) && d.size > 26 && d[14, 4].unpack1("V").to_i.between?(12, 124)
      return "PE32 executable" if d.start_with?("MZ".b) && d.size > 64 && d[d[60, 4].unpack1("V").to_i, 4] == "PE\x00\x00".b rescue nil
      MAGICS.each { |m, t| return t if d.start_with?(m) }
      nil
    end
  end
end
