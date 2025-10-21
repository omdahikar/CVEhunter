# In example_vulnerable.py
import pickle
import base64

# This is a base64 encoded string representing a pickled object.
# An attacker would provide this input.
user_input = "gASVBwAAAAAAAACMCGRlbW9uLmNvZGVjlIwIcHJpbnQoMTIzKZSMAnRwLg=="

# The application decodes and loads the untrusted data.
decoded_input = base64.b64decode(user_input)
pickle.loads(decoded_input) # This line is vulnerable to RCE

print("Done.")