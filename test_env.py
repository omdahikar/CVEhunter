# In test_env.py
from dotenv import load_dotenv
import os

# This will explicitly look for a file named .env
env_path = os.path.join(os.path.dirname(__file__), '.env')
loaded = load_dotenv(dotenv_path=env_path)

if loaded:
    print("✅ SUCCESS: The .env file was found and loaded.")
else:
    print("❌ ERROR: Could not find the .env file.")
    print(f"   - I was looking for it at this exact path: {env_path}")

# Now let's check the keys themselves
gemini_key = os.getenv("GEMINI_API_KEY")
openrouter_key = os.getenv("OPENROUTER_API_KEY")

print("\n--- Loaded Keys ---")
if gemini_key:
    print("   - GEMINI_API_KEY: Found!")
else:
    print("   - GEMINI_API_KEY: NOT FOUND.")

if openrouter_key:
    print("   - OPENROUTER_API_KEY: Found!")
else:
    print("   - OPENROUTER_API_KEY: NOT FOUND.")