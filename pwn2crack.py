import logging
import base64
import requests
import json
import os

import pwnagotchi.plugins as plugins
from threading import Lock
from pwnagotchi.ui.components import LabeledValue
from pwnagotchi.ui.view import BLACK
import pwnagotchi.ui.fonts as fonts

# This is the main plugin class.
class Pwn2Crack(plugins.Plugin):
    __author__ = 'me@CyberGladius.com'
    __version__ = '1.1.0'
    __license__ = 'GPL3'
    __description__ = 'This Pwnagotchi plugin will evaluate captured handshakes from pcap files, clean and convert complete handshakes to Hashcat-compatible 22000 hashes, and then create a new hashlist within Hashtopolis.'
    # Minimum acceptable hcxtools version. The original plugin pinned an exact
    # string match to 6.2.7, which silently disabled it on any newer build.
    hcxtools_version_min = (6, 2, 7)

    """
      Pwn2Crack aims to streamline a Red Teamer or PenTester process from handshake capture to cracking passwords.
      This plugin requires  https://github.com/ZerBea/hcxtools/releases/tag/6.2.7
    """

    def __init__(self):
        self.running = False
        self.lock = Lock()

    # This function is called when the config.toml file is changed. This is needed to be able to read the options of other pluguin from the config.toml file.
    def on_config_changed(self, config):
        self.config = config
        # Test if any  options have been set in the config.toml file.
        if 'pwn2crack' not in self.config['main']['plugins']:
            logging.error('[Pwn2Crack] The config.toml file is missing the pwn2crack section. Please add it to the config file.')
            self.running = False
            return
        # Check if all required settings have been set in the config.toml file, and if optional setting have been set, set them to default values.
        # Check for the required settings. Disable the plugin if they are not set.
        # Test if  self.config['main']['plugins']['pwn2crack']['htserver'] is set and not empty.
        if 'htserver' not in self.config['main']['plugins']['pwn2crack']:
            logging.error('[Pwn2Crack] The Hashtopolis server is not set. Please set it in the config file.')
            self.running = False
            return
        if 'accesskey' not in self.config['main']['plugins']['pwn2crack']:
            logging.error('[Pwn2Crack] The Hashtopolis API key is not set. Please set it in the config file.')
            self.running = False
            return

        # Check for the optional settings. If they are not set, set them to default values.
        # If hashisSecret is not set, then set it to True.
        if 'hashisSecret' not in self.config['main']['plugins']['pwn2crack']:
            logging.debug('[Pwn2Crack] The hashisSecret option is not set. Setting it to True.')
            self.config['main']['plugins']['pwn2crack']['hashisSecret'] = bool(True)
        # If useBrain not set, then set it to False.
        if 'useBrain' not in self.config['main']['plugins']['pwn2crack']:
            logging.debug('[Pwn2Crack] The useBrain option is not set. Setting it to False.')
            self.config['main']['plugins']['pwn2crack']['useBrain'] = bool(False)
        # if brainFeatures is not set, then set it to 0.
        if 'brainFeatures' not in self.config['main']['plugins']['pwn2crack']:
            logging.debug('[Pwn2Crack] The brainFeatures option is not set. Setting it to 0.')
            self.config['main']['plugins']['pwn2crack']['brainFeatures'] = int(0)
        # if numhashtoupload is not set, then set it to 0.
        if 'numhashtoupload' not in self.config['main']['plugins']['pwn2crack']:
            logging.debug('[Pwn2Crack] The numhashtoupload option is not set. Setting it to 0.')
            self.config['main']['plugins']['pwn2crack']['numhashtoupload'] = int(0)
        # If uploadwordlist is not set, then set it to False.
        if 'uploadwordlist' not in self.config['main']['plugins']['pwn2crack']:
            logging.debug('[Pwn2Crack] The uploadwordlist option is not set. Setting it to False.')
            self.config['main']['plugins']['pwn2crack']['uploadwordlist'] = bool(False)
        # If genwordlist is not set, then set it to False.
        if 'genwordlist' not in self.config['main']['plugins']['pwn2crack']:
            logging.debug('[Pwn2Crack] The genwordlist option is not set. Setting it to False.')
            self.config['main']['plugins']['pwn2crack']['genwordlist'] = bool(False)

    # This function is called when the plugin is loaded. We will preform some checks to make sure the plugin can run without errors.
    def on_loaded(self):
        # Test if the binary 'hcxtools' is available in the system.
        # If not, we cannot use this plugin. So we will disable it and report an error in the log.
        if not os.path.exists('/usr/bin/hcxpcapngtool'):
            logging.error('[Pwn2Crack] The binary "hcxpcapngtool" is not available on your system. Please install the "hcxtools" package.')
            return
        # Test if the binary 'hcxpcaptool' is on the required version.
        # If not, we cannot use this plugin. So we will disable it and report an error in the log.
        version_output = os.popen('/usr/bin/hcxpcapngtool --version').read()
        try:
            hcxtoolsVersion = version_output.split(' ')[1].split('\n')[0]
            parts = tuple(int(x) for x in hcxtoolsVersion.split('.')[:3])
        except (IndexError, ValueError):
            logging.error('[Pwn2Crack] Could not parse the hcxpcapngtool version from: ' + version_output.strip())
            return
        logging.debug('[Pwn2Crack] The binary "hcxpcapngtool" is on version ' + hcxtoolsVersion + '. Required minimum is ' + '.'.join(str(x) for x in self.hcxtools_version_min) + '.')
        if parts < self.hcxtools_version_min:
            logging.error('[Pwn2Crack] hcxpcapngtool ' + hcxtoolsVersion + ' is older than the required minimum. Please update the "hcxtools" package.')
            return
        # All checks passed. Enable the plugin.
        logging.debug('[Pwn2Crack] All Tests passed. Enabling the plugin.')
        self.running = True

    # On captured handshake, use hcxpcapngtool to confirm the pcap file is a valid handshake, and then convert it to a hashcat 22000 hash. Save the good hashes to a file with a matching name, but with a .22000 extension.
    def on_handshake(self, agent, filename, access_point, client_station):
        if not self.running:
            return

        logging.debug('[Pwn2Crack] A handshake was captured.')

        with self.lock:
            # Set the hash output file name.
            # Pwnagotchi stores pcaps as "<AP-ESSID>_<AP-BSSID>.pcapng". Mesh APs share an
            # ESSID and password but have different BSSIDs, so keying the hashlist on the
            # ESSID bundles all hashes for one password into one file and one hashlist.
            # Filenames are <ESSID>_<BSSID>.pcapng. Cut at the underscore before the
            # BSSID so every capture of a network maps to one stable hashlist name.
            # A fixed -6 slice truncated short names inconsistently and split a single
            # network across several hashlists.
            base_name = str(filename.split('/')[-1].split('.')[0])
            if '_' in base_name:
                base_name = base_name.rsplit('_', 1)[0]
            self.hash_output_filename = base_name + '.22000'
            self.hash_output_filename_wordlist = self.hash_output_filename + '.wordlist'
            # Check if the the hashes have already been uploaded to Hashtopolis. If yes, then we will not convert the pcap file to a hashcat 22000 hash.
            # Check if "self.hash_output_filename + '.uploaded'" exists in "self.config['bettercap']['handshakes']" folder.
            # If yes, then the hashes have already been uploaded to Hashtopolis. If no, then the hashes have not been uploaded to Hashtopolis.
            # This avoids uploading duplicate hashes of the same password to Hashtopolis.
            if os.path.exists(self.hash_output_filename + '.uploaded'):
                logging.debug('[Pwn2Crack] The hashes have already been uploaded to Hashtopolis. Skipping the handshake.')
                return
            else:
                logging.debug('[Pwn2Crack] The hashes have not been uploaded to Hashtopolis. Converting the handshake to 22000 format. - FILE: ' + self.hash_output_filename )
            # Confirm the pcap file is a valid handshake.
            # Run the hcxpcapngtool command, and save the output to a variable.
            hcxpcapngtool_test_output = os.popen('/usr/bin/hcxpcapngtool -o /dev/null ' + filename).read()
            # Check if the output contains the string 'EAPOL pairs written to 22000 hash file'. If no, the pcap file is not a valid PKMID or 4Way handshake. Delete it.
            if 'written to 22000 hash file' in hcxpcapngtool_test_output:
                logging.debug('[Pwn2Crack] The pcap file is a valid handshake.')
                # Set the hcxpcapngtool command to convert the pcap file to a hashcat 22000 hash.
                hcxpcapngtool_cmd = '/usr/bin/hcxpcapngtool -o ' + self.hash_output_filename + ' ' + filename

                # if the user has set the self.options['genwordlist'] in the config.toml file, then we will generate a wordlist from the captured handshake.
                # Override the hcxpcapngtool_cmd command to generate a wordlist from the captured handshake.
                if self.options['genwordlist']:
                    hcxpcapngtool_cmd = '/usr/bin/hcxpcapngtool -E ' + self.hash_output_filename_wordlist + ' -R '+ self.hash_output_filename_wordlist + ' -o ' + self.hash_output_filename + ' ' + filename
                    # Set the hcxeiutool(wordlist genorator from hcxtools) command to generate a wordlist from the captured handshake. If this command is set we will run it later after we confirm the pcap file is a valid handshake.
                    # hcxeiutool -i <InputPcapFileWordlist> -d <tmpWordlist> -x <tmpWordlist> -c <tmpWordlist> -s <tmpWordlist>
                    hcxeiutool_cmd = '/usr/bin/hcxeiutool -i ' + self.hash_output_filename_wordlist + ' -d ' + self.hash_output_filename_wordlist + ' -x ' + self.hash_output_filename_wordlist + ' -c ' + self.hash_output_filename_wordlist + ' -s ' + self.hash_output_filename_wordlist
                    logging.debug('[Pwn2Crack] Generating a wordlist from the captured handshake.')

                # Run the command to convert the pcap file to a hashcat 22000 hash.
                hcxpcapngtool_output = os.popen(hcxpcapngtool_cmd).read()

                # Check that the output file(filename + '.22000') was created and is not empty.
                if os.path.exists(self.hash_output_filename) and os.path.getsize(self.hash_output_filename) > 0:
                    logging.debug('[Pwn2Crack] The pcap file was converted to a hashcat 22000 hash.')

                    # if the hcxeiutool_cmd is set, then we will generate a wordlist from the captured handshake file.
                    if self.options['genwordlist']:
                        # Run the command to generate a wordlist from the captured handshake.
                        hcxeiutool_output = os.popen(hcxeiutool_cmd).read()
                        # Check that the output file(self.hash_output_filename_wordlist) was created and is not empty.
                        if os.path.exists(self.hash_output_filename_wordlist) and os.path.getsize(self.hash_output_filename_wordlist) > 0:
                            logging.debug('[Pwn2Crack] The wordlist was generated from the captured handshake.')
                            # Open the new wordlist file, and read the contents, sort it and remove duplicates, then save it back to the file overwriting the old contents.
                            with open(self.hash_output_filename_wordlist, 'r') as file:
                                wordlist = file.readlines()
                                wordlist = sorted(set(wordlist))
                            with open(self.hash_output_filename_wordlist, 'w') as file:
                                file.writelines(wordlist)

            # If the output does not contain the string 'written to 22000 hash file', then the pcap file is not a valid PKMID or 4Way handshake. Delete it.
            if 'written to 22000 hash file' not in hcxpcapngtool_test_output:
                logging.info('[Pwn2Crack] The pcap file is not a valid handshake. Deleting file:' + filename)
                os.remove(filename)
                # Confirm the pcap file was deleted.
                if not os.path.exists(filename):
                    logging.debug('[Pwn2Crack] The pcap file was deleted for being incomplete. FILE: ' + filename)
                # If the pcap file was not deleted, then send an error to the log.
                if os.path.exists(filename):
                    logging.error('[Pwn2Crack] Could not delete the pcap file. Please delete it manually. FILE: ' + filename)

    # When the Internet is available, upload all the .22000 files in the pwnagotchi handshakes directory to Hashtopolis.
    def on_internet_available(self, agent):
        if not self.running:
            return
        logging.debug('[Pwn2Crack] Internet is available. Trying to upload hashes.')
        # Create a list of all files ending in .22000 in the pwnagotchi handshakes directory.
        hashlist_to_upload = []
        for filename in os.listdir(self.config['bettercap']['handshakes']):
            if filename.endswith('.22000'):
                hashlist_to_upload.append(filename)
        # For each file in the list, upload it to Hashtopolis using the API.
        for filename in hashlist_to_upload:
            logging.debug('[Pwn2Crack] Uploading ' + filename + ' to Hashtopolis.')
            HTAccess.upload_hash_to_hashtopolis(self.config['bettercap']['handshakes'] + '/' + filename, self.options['htserver'], self.options['accesskey'], self.options['hashisSecret'], self.options['useBrain'], self.options['brainFeatures'], self.options['numhashtoupload'])
        # If self.options['uploadwordlist'] is set to true, then upload the wordlist to Hashtopolis.
        if self.options['uploadwordlist']:
            # Create a list of all files ending in .wordlist in the pwnagotchi handshakes directory.
            wordlist_to_upload = []
            for filename in os.listdir(self.config['bettercap']['handshakes']):
                if filename.endswith('.wordlist'):
                    wordlist_to_upload.append(filename)
                    # Upload the wordlist to Hashtopolis using the API.
            for filename in wordlist_to_upload:
                logging.debug('[Pwn2Crack] Uploading ' + filename + ' to Hashtopolis.')
                HTAccess.upload_wordlist_to_hashtopolis(self.config['bettercap']['handshakes'] + '/' + filename, self.options['htserver'], self.options['accesskey'])

class HTAccess:
    __description__ = 'This class contains functions to access Hashtopolis using the APIv2.'

    # APIv2 is JSON:API over a JWT bearer token. Everything below assumes the
    # hashlist format is WPA (1) and the hashtype is hashcat 22000.
    API_TIMEOUT = 30

    @staticmethod
    def _auth_headers(accesskey):
        return {
            "Authorization": "Bearer " + accesskey,
            "Content-Type": "application/vnd.api+json",
            "Accept": "application/vnd.api+json",
        }

    @staticmethod
    def _post_json(url, accesskey, payload):
        """POST a JSON:API document. Returns (status_code, response_text).
        Never raises on HTTP error status - the caller inspects the code."""
        try:
            response = requests.post(url, data=json.dumps(payload),
                                     headers=HTAccess._auth_headers(accesskey),
                                     timeout=HTAccess.API_TIMEOUT)
        except requests.exceptions.RequestException as error:
            logging.error('[Pwn2Crack] The request to Hashtopolis failed. Check the server URL and token.')
            logging.debug(error)
            return None, str(error)
        return response.status_code, response.text

    @staticmethod
    def _api_base(htserver):
        # Strip a trailing slash so we never build '//api/v2'.
        return htserver.rstrip('/')

    # Convert a .22000 file into a new hashlist, in one APIv2 create call.
    def upload_hash_to_hashtopolis(hashfile, htserver, accesskey, hashisSecret, useBrain, brainFeatures, numhashtoupload):
        # One hashlist per capture file, so the list name identifies the AP/ESSID.
        # Hashtopolis also refuses duplicate names, which keeps re-captures from
        # piling up new lists for the same network.
        hashlist_name = str(hashfile.split('/')[-1].split('.')[0])
        api_base = HTAccess._api_base(htserver)

        # Read, de-duplicate and optionally truncate the hash lines.
        with open(hashfile, 'r') as file:
            hashlist = file.readlines()
        hashlist = sorted(set(line for line in hashlist if line.strip()))
        if numhashtoupload > 0:
            hashlist = hashlist[:numhashtoupload]
        if not hashlist:
            logging.error('[Pwn2Crack] The hash file is empty. Nothing to upload - FILE: ' + hashfile)
            return
        hash_count = len(hashlist)
        hash_data = ''.join(hashlist)

        # APIv2 takes the hashes base64-encoded as sourceData with sourceType paste.
        request_json_data = {
            "data": {
                "type": "hashlist",
                "attributes": {
                    "name": hashlist_name,
                    "format": 1,            # 1 = WPA/hc22000
                    "hashTypeId": 22000,
                    "hashCount": hash_count,
                    "separator": ":",
                    "isSecret": bool(hashisSecret),
                    "isHexSalt": False,
                    "isSalted": False,
                    "accessGroupId": 1,
                    "notes": "Uploaded by pwn2crack from " + str(hashfile.split('/')[-1]),
                    "useBrain": bool(useBrain),
                    "brainFeatures": int(brainFeatures),
                    "isArchived": False,
                    "sourceType": "paste",
                    "sourceData": base64.b64encode(hash_data.encode()).decode(),
                },
            }
        }

        # Create the hashlist directly. There is no pre-flight GET: listing hashlists
        # has proven unreliable on some deployments, while create/append are solid.
        # A 409 on create means the network already has a list, so append to it.
        request_json_data['data']['attributes']['hashCount'] = hash_count
        request_json_data['data']['attributes']['name'] = hashlist_name
        status_code, response_text = HTAccess._post_json(api_base + '/api/v2/ui/hashlists', accesskey, request_json_data)

        # The list may exist even though the lookup above did not find it (lookup can
        # fail transiently). A 409 on create means the name is taken, so fall back to
        # appending into whichever list owns that name.
        if status_code == 409:
            logging.debug('[Pwn2Crack] Hashlist "'
                          + hashlist_name + '" already exists. Appending instead.')
            existing_id = HTAccess._find_hashlist_id(api_base, accesskey, hashlist_name)
            if existing_id is None:
                logging.error('[Pwn2Crack] Hashlist "'
                              + hashlist_name + '" exists but its id could not be read. FILE: ' + hashfile)
                return
            new_hashes = HTAccess._filter_unknown_hashes(api_base, accesskey, existing_id, hashlist)
            if not new_hashes:
                logging.debug('[Pwn2Crack] All hashes already present in "' + hashlist_name + '". FILE: ' + hashfile)
                os.rename(hashfile, hashfile + '.uploaded')
                return
            append_code, append_text = HTAccess._append_hashes(api_base, accesskey, existing_id, new_hashes)
            if append_code in (200, 204):
                logging.info('[Pwn2Crack] Added ' + str(len(new_hashes)) + ' hash(es) to existing hashlist "' + hashlist_name + '". FILE: ' + hashfile)
                os.rename(hashfile, hashfile + '.uploaded')
            else:
                logging.error('[Pwn2Crack] Could not append to "' + hashlist_name + '". Status: ' + str(append_code))
                logging.error('[Pwn2Crack] Response: ' + str(append_text)[:500])
            return

        # APIv2 returns 201 Created with {"data": {"id": <hashlistId>, ...}}.
        if status_code == 201 and '"id"' in response_text:
            logging.info('[Pwn2Crack] Created hashlist "' + hashlist_name + '" with ' + str(hash_count) + ' hash(es). FILE: ' + hashfile)
            os.rename(hashfile, hashfile + '.uploaded')
        else:
            logging.error('[Pwn2Crack] The hashlist "'
                          + hashlist_name + '" could not be created.')
            logging.error('[Pwn2Crack] Status Code: ' + str(status_code))
            logging.error('[Pwn2Crack] Response: ' + str(response_text)[:500] + ' -- ' + str(hashfile))

    @staticmethod
    def _find_hashlist_id(api_base, accesskey, name, page_size=1000):
        """Return the id of the hashlist called <name>, or None if it does not exist.

        Pages through the collection with the smallest query string that the server
        accepts. Fancy include/filter parameters have returned 400 on this deployment,
        so the name match is done locally instead.
        """
        url = api_base + '/api/v2/ui/hashlists?page%5Bsize%5D=' + str(page_size)
        try:
            response = requests.get(url, headers=HTAccess._auth_headers(accesskey),
                                    timeout=HTAccess.API_TIMEOUT)
        except requests.exceptions.RequestException as error:
            logging.error('[Pwn2Crack] Could not list hashlists.')
            logging.debug(error)
            return None
        if response.status_code != 200:
            logging.error('[Pwn2Crack] Listing hashlists failed. Status: ' + str(response.status_code))
            logging.debug('[Pwn2Crack] Response: ' + response.text[:300])
            return None
        try:
            body = response.json()
        except ValueError:
            logging.error('[Pwn2Crack] Hashtopolis returned unparsable JSON while listing hashlists.')
            return None
        for item in body.get('data', []):
            if item.get('attributes', {}).get('name') == name:
                return item.get('id')
        return None

    @staticmethod
    def _filter_unknown_hashes(api_base, accesskey, hashlist_id, hash_lines):
        """Drop hashes Hashtopolis already holds in this hashlist, by hash field only."""
        # WPA/hc22000 line layout: WPA*TYPE*PMKID/MIC*MAC_AP*MAC_STA*ESSID*ANONCE*EAPOL*MESSAGEPAIR
        # The hash value is field 3 (index 2). Query by that so we compare like with like.
        wanted = {}
        for line in hash_lines:
            parts = line.strip().split('*')
            if len(parts) > 2:
                wanted[parts[2]] = line.strip()
        if not wanted:
            return [line.strip() for line in hash_lines]
        url = api_base + '/api/v2/ui/hashlists/' + str(hashlist_id) + '/hashes'
        try:
            response = requests.get(url, headers=HTAccess._auth_headers(accesskey),
                                    timeout=HTAccess.API_TIMEOUT)
            if response.status_code != 200:
                # Cannot de-duplicate - send everything, Hashtopolis tolerates repeats.
                return [line.strip() for line in hash_lines]
            for item in response.json().get('data', []):
                value = item.get('attributes', {}).get('hash')
                if isinstance(value, str):
                    wanted.pop(value, None)
        except (requests.exceptions.RequestException, ValueError) as error:
            logging.debug(error)
            return [line.strip() for line in hash_lines]
        return list(wanted.values())

    @staticmethod
    def _append_hashes(api_base, accesskey, hashlist_id, hash_lines):
        """Add bare hash lines to an existing hashlist (JSON:API 'add hashes' relation)."""
        payload = {"data": [{"type": "hash", "attributes": {"hash": line}} for line in hash_lines]}
        url = api_base + '/api/v2/ui/hashlists/' + str(hashlist_id) + '/relationships/hashes'
        return HTAccess._post_json(url, accesskey, payload)

    def upload_wordlist_to_hashtopolis(wordlistfile, htserver, accesskey):
        ht_api_url = HTAccess._api_base(htserver) + '/api/v2/ui/files'
        wordlist_name = wordlistfile.split('/')[-1].split('.')[0]

        with open(wordlistfile, 'r') as file:
            wordlist = sorted(set(line for line in file if line.strip()))
        if not wordlist:
            logging.error('[Pwn2Crack] The wordlist is empty. Nothing to upload - FILE: ' + wordlistfile)
            return
        wordlist_data = ''.join(wordlist)

        request_json_data = {
            "data": {
                "type": "file",
                "attributes": {
                    "filename": wordlist_name,
                    "isSecret": False,
                    "fileType": 0,          # 0 = wordlist
                    "accessGroupId": 1,
                    "sourceType": "inline",
                    "sourceData": base64.b64encode(wordlist_data.encode()).decode(),
                },
            }
        }

        status_code, response_text = HTAccess._post_json(ht_api_url, accesskey, request_json_data)

        if status_code == 201 and '"id"' in response_text:
            logging.info('[Pwn2Crack] The wordlist was uploaded to Hashtopolis. FILE: ' + wordlistfile)
            os.rename(wordlistfile, wordlistfile + '.uploaded')
        else:
            logging.error('[Pwn2Crack] The wordlist was not uploaded to Hashtopolis.')
            logging.error('[Pwn2Crack] Status Code: ' + str(status_code))
            logging.error('[Pwn2Crack] Response: ' + str(response_text)[:500] + ' -- ' + str(wordlistfile))
