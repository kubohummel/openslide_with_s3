import openslide

import ctypes

# Load the library (adjust path to your built .so)
lib = ctypes.CDLL("libopenslide.so")

# Configure S3 before any openslide_open() calls
lib.openslide_set_s3_endpoint(b"https://s3.example.com")
lib.openslide_set_s3_bucket(b"my-bucket")
lib.openslide_set_s3_region(b"us-east-1")
lib.openslide_set_s3_credentials(b"AKID...", b"SECRET...")
lib.openslide_set_s3_prefix(b"s3://")



slide = openslide.OpenSlide("s3://../Philips-2.tiff")
tile = slide.read_region((0, 0), 0, (256, 256))

print(tile.size)