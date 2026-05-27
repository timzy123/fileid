# File type Identifier using magic numbers
import sys
from pathlib import Path
from typing import Optional, Tuple

class FileIdentifier: 
    """Identifies file types using digital signature"""
    #Dictionary of magic numbers
    SIGNATURES = [
        #Images
        (0,b'\xFF\xD8\xFF','JPEG','JPEG image'),
        (0,b'\x89PNG\r\n\x1a\n','PNG','PNG image'),
        (0,b'GIF87a','GIF','GIF image (87a)'),
        (0,b'GIF89a','GIF','GIF image (89a)'),
        (0,b'BM','BMP','Bitmap image'),
        (0,b'\x00\x00\x01\x00','ICO','Icon file'),
        (0,b'RIFF\x00\x00\x00\x00WEBP','WEBP','WebP image'),

        #Documents
        (0,b'%PDF','PDF','PDF document'),
        (0,b'PK\x03\x04','ZIP/DOCX/XLSX/PPTX','ZIP archive or Office document'),
        (0,b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1','DOC/XLS/PPT','Microsoft Office document(old format)'),
        (0,b'{\\rtf','RTF','Rich Text Format'),

        #Archives
        (0,b'PK\x05\x06','ZIP','ZIP archive(empty)'),
        (0,b'PK\x07\x08','ZIP','ZIP archive(spanned)'),
        (0,b'Rar!\x1a\x07\x01\x00','RAR','RAR archive (v5.0+)'),
        (0,b'\x1f\x8b\x08','GZIP','GZIP compressed file'),
        (0,b'BZh','BZIP2','BZIP2 compressed file'),
        (0,b'7z\xBC\xAF\x27\x1C','7Z','7-Zip archive'),
        (257,b'ustar','TAR','TAR archive'),

        #Audio
        (0,b'ID3','MP3','MP3 audio (with ID3)'),
        (0,b'\xFF\xFB','MP3','MP3 audio'),
        (0,b'\xFF\xF3','MP3','MP3 audio'),
        (0,b'\xFF\xF2','MP3','MP3 audio'),
        (0,b'RIFF','WAV/AVI','WAV audio or AVI video'),
        (0,b'fLaC','FLAC','FLAC audio'),
        (0,b'OggS','OGG','OGG audio'),
        (4,b'ftyp','M4A/MP4','M4A audio or MP4 video'),

        #Video
        (0,b'\x00\x00\x00\x14ftyp','MP4','MP4 video'),
        (0,b'\x00\x00\x00\x18ftyp','MP4','MP4 video'),
        (0,b'\x00\x00\x00\x1cftyp','MP4','MP4 video'),
        (0,b'\x00\x00\x00\x20ftyp','MP4','MP4 video'),
        (0,b'\x1aE\xDF\xA3','MKV','Matroska video'),
        (0,b'FLV','FLV','Flash video'),

        #Executables
        (0,b'MZ','EXE','Windows executable'),
        (0,b'\x7fELF','ELF','Linux/Unix executable'),
        (0,b'\xFE\xED\xFA\xCE','MACH-O','macOS executable (32-bit)'),
        (0,b'\xFE\xED\xFA\xCF','MACH-O','macOS executable (64-bit)'),
        (0,b'\xCF\xFA\xED\xFE','MACH-O','macOS executable (reverse byte order)'),
        (0,b'#!','SCRIPT','Shell script or interpreter script'),

        #Database
        (0,b'SQLite format 3','SQLITE','SQLite database'),

        #Other
        (0,b'<?xml','XML','XML document'),
        (0,b'<html','HTML','HTML document'),
        (0,b'<!DOCTYPE html','HTML','HTML5 document'),
        (0,b'\x1f\x9d','Z','Compressed file (compress)'),
        (0,b'\x1f\xa0','Z','Compressed file (LZH)')
    ]

    def __init__(self, max_read_bytes: int = 512):
        """
        Initialize the file identifier
        
        Args:
            max_read_bytes: Maximum number of bytes to read from file header
        """
        self.max_read_bytes = max_read_bytes
    
    def identify(self, file_path: str) -> Tuple[Optional[str], Optional[str]]:
        """
        Identify file type by reading magic numbers
        
        Args:
            file_path: Path to the file to identify
            
        Returns:
            Tuple of (file_type, description) or (None, None) if unknown
        """
        path = Path(file_path)
        
        if not path.exists():
            return None, "File not found"
        
        if not path.is_file():
            return None, "Not a regular file"
        
        try:
            with open(path, 'rb') as f:
                header = f.read(self.max_read_bytes)
            
            # Check each signature
            for offset, signature, file_type, description in self.SIGNATURES:
                if len(header) >= offset + len(signature):
                    if header[offset:offset + len(signature)] == signature:
                        # Special handling for certain formats
                        if file_type == 'WAV/AVI':
                            # Distinguish between WAV and AVI
                            if len(header) >= 12:
                                if header[8:12] == b'WAVE':
                                    return 'WAV', 'WAV audio'
                                elif header[8:12] == b'AVI ':
                                    return 'AVI', 'AVI video'
                        elif file_type == 'ZIP/DOCX/XLSX/PPTX':
                            # Try to distinguish Office formats from plain ZIP
                            return self._identify_zip_variant(path)
                        else:
                            return file_type, description
            
            # Check if it's plain text
            if self._is_text_file(header):
                return 'TEXT', 'Plain text file'
            
            return 'UNKNOWN', 'Unknown file type'
            
        except Exception as e:
            return None, f"Error reading file: {str(e)}"
    
    def _identify_zip_variant(self, path: Path) -> Tuple[str, str]:
        """Try to identify if ZIP is actually a DOCX, XLSX, or PPTX"""
        try:
            import zipfile
            with zipfile.ZipFile(path, 'r') as zf:
                filelist = zf.namelist()
                
                # Check for Office Open XML signatures
                if 'word/' in str(filelist):
                    return 'DOCX', 'Microsoft Word document'
                elif 'xl/' in str(filelist):
                    return 'XLSX', 'Microsoft Excel spreadsheet'
                elif 'ppt/' in str(filelist):
                    return 'PPTX', 'Microsoft PowerPoint presentation'
                elif '[Content_Types].xml' in filelist:
                    return 'OFFICE', 'Microsoft Office document'
        except (zipfile.BadZipFile, KeyError, OSError):
            pass
        
        return 'ZIP', 'ZIP archive'
    
    def _is_text_file(self, data: bytes, threshold: float = 0.95) -> bool:
        """
        Check if data appears to be text
        
        Args:
            data: Bytes to check
            threshold: Minimum ratio of printable characters
            
        Returns:
            True if appears to be text
        """
        if len(data) == 0:
            return False
        
        # Count printable ASCII and common whitespace
        printable = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
        ratio = printable / len(data)
        
        return ratio >= threshold

 
def main():
    """Command-line interface"""
    if len(sys.argv) < 2:
        print("Usage: python File_Identifier_Project.py <file_path> [file_path2 ...]")
        print("\nExample:")
        print("  python File_Identifier_Project.py image.jpg document.pdf archive.zip")
        sys.exit(1)
    
    identifier = FileIdentifier()
    
    print("File Type Identifier - Using Magic Numbers")
    print("=" * 60)
    
    for file_path in sys.argv[1:]:
        file_type, description = identifier.identify(file_path)
        
        if file_type:
            print(f"\n📁 File: {file_path}")
            print(f"   Type: {file_type}")
            print(f"   Description: {description}")
        else:
            print(f"\n❌ File: {file_path}")
            print(f"   Error: {description}")
    
    print("\n" + "=" * 60)


if __name__ == "__main__":
    main()

